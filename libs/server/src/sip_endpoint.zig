const std = @import("std");
const net = @import("rivulet-net");
const sip = @import("rivulet_sip");

const max_nonce_bytes: usize = 32;
const max_username_bytes: usize = 128;
const max_cnonce_bytes: usize = 128;
const max_tag_bytes: usize = 32;
const max_contact_uri_bytes: usize = 512;
const max_call_id_bytes: usize = 256;
const max_aor_part_bytes: usize = 255;
const max_contacts_per_request: usize = 64;
const ack_timeout_us: u64 = 32_000_000;

pub const Transport = enum {
    udp,
    tcp,
};

pub const Route = union(enum) {
    udp: net.Address,
    tcp: u64,
};

pub const MessageDecision = enum {
    accept,
    bad_request,
    forbidden,
    unsupported_media_type,
    service_unavailable,
};

pub const MessageContext = struct {
    request: *const sip.message.Request,
    authenticated_user: []const u8,
    registered: bool,
    content_type: ?[]const u8,
    body: []const u8,
    now_us: u64,
};

pub const MessageHandler = struct {
    context: *anyopaque,
    handle: *const fn (
        context: *anyopaque,
        message: *const MessageContext,
    ) MessageDecision,
};

pub const Credential = struct {
    username: []const u8,
    password: []const u8,
};

pub const Config = struct {
    domain: []const u8,
    realm: []const u8,
    credentials: []const Credential,
    contact_uri: []const u8 = &.{},
    nonce_ttl_us: u64 = 300_000_000,
    minimum_expires_seconds: u32 = 60,
    default_expires_seconds: u32 = 3_600,
    maximum_expires_seconds: u32 = 86_400,
    maximum_bindings: usize = 1_024,
    maximum_bindings_per_aor: usize = 16,
    maximum_transactions: usize = 256,
    maximum_dialogs: usize = 128,
    maximum_nonces: usize = 256,
    maximum_replay_records: usize = 2_048,
    maximum_messages: usize = 64,
    allow_registered_message_without_auth: bool = false,
};

pub const Outbound = struct {
    route: Route,
    wire: []u8,
    status: u16,
};

pub const StartMessageResult = enum {
    queued,
    no_registration,
    capacity,
};

pub const Stats = struct {
    requests_received: u64 = 0,
    responses_scheduled: u64 = 0,
    unauthorized: u64 = 0,
    bad_requests: u64 = 0,
    registrations_updated: u64 = 0,
    registrations_removed: u64 = 0,
    invites_accepted: u64 = 0,
    dialog_acks: u64 = 0,
    byes_accepted: u64 = 0,
    messages_received: u64 = 0,
    retransmissions_sent: u64 = 0,
    client_requests_started: u64 = 0,
    client_responses_received: u64 = 0,
    client_timeouts: u64 = 0,
    client_retransmissions_sent: u64 = 0,
    expired_dialogs: u64 = 0,
    expired_bindings: u64 = 0,
    active_bindings: usize = 0,
    active_dialogs: usize = 0,
    active_transactions: usize = 0,
    pending_messages: usize = 0,
    active_nonces: usize = 0,
};

const NonceRecord = struct {
    value: [max_nonce_bytes]u8 = undefined,
    len: u8 = 0,
    expires_at_us: u64 = 0,

    fn slice(self: *const NonceRecord) []const u8 {
        return self.value[0..self.len];
    }
};

const NonceToken = struct {
    value: [max_nonce_bytes]u8 = undefined,
    len: u8 = 0,

    fn slice(self: *const NonceToken) []const u8 {
        return self.value[0..self.len];
    }
};

const ReplayRecord = struct {
    nonce: [max_nonce_bytes]u8 = undefined,
    nonce_len: u8 = 0,
    username: [max_username_bytes]u8 = undefined,
    username_len: u8 = 0,
    cnonce: [max_cnonce_bytes]u8 = undefined,
    cnonce_len: u16 = 0,
    max_nonce_count: u32 = 0,
    expires_at_us: u64 = 0,
};

const Binding = struct {
    aor_user: []u8,
    aor_host: []u8,
    contact_uri: []u8,
    call_id: []u8,
    cseq: u32,
    expires_at_us: u64,
    updated_at_us: u64,
    route: Route,
    transport: Transport,
};

const Dialog = struct {
    id: u64,
    call_id: []u8,
    local_tag: [max_tag_bytes]u8 = undefined,
    local_tag_len: u8 = 0,
    remote_tag: []u8,
    remote_cseq: u32,
    invite_transaction_id: u64,
    confirmed: bool = false,
    ack_deadline_us: ?u64 = null,

    fn localTag(self: *const Dialog) []const u8 {
        return self.local_tag[0..self.local_tag_len];
    }
};

const TransactionEntry = struct {
    id: u64,
    route: Route,
    transaction: sip.transaction.ServerTransaction,
    last_response: ?[]u8 = null,
    last_status: u16 = 0,
    invite_2xx_pending: bool = false,
    cleanup_at_us: ?u64 = null,
    linked_dialog_id: ?u64 = null,
};

const ClientTransactionEntry = struct {
    id: u64,
    route: Route,
    transport: Transport,
    transaction: sip.transaction.ClientTransaction,
    request_wire: []u8,
};

const MessageRecord = struct {
    content_type: []u8,
    body: []u8,
};

const AuthOutcome = union(enum) {
    authorized: *const Credential,
    challenge: bool,
    bad_request,
};

const ContactSpec = struct {
    uri: []const u8,
    expires_seconds: u32,
};

const ParsedContact = struct {
    uri: []const u8,
    expires_seconds: ?u32 = null,
};

const allow_header_value =
    "REGISTER, INVITE, ACK, BYE, OPTIONS, MESSAGE";

pub const SipEndpoint = struct {
    allocator: std.mem.Allocator,
    domain: []u8,
    realm: []u8,
    contact_uri: []u8,
    credentials: []Credential,
    opaque_value: [max_nonce_bytes]u8 = undefined,
    opaque_len: u8 = 0,
    random: std.Random.DefaultCsprng,
    nonce_ttl_us: u64,
    minimum_expires_seconds: u32,
    default_expires_seconds: u32,
    maximum_expires_seconds: u32,
    maximum_bindings: usize,
    maximum_bindings_per_aor: usize,
    maximum_transactions: usize,
    maximum_dialogs: usize,
    maximum_nonces: usize,
    maximum_replay_records: usize,
    maximum_messages: usize,
    allow_registered_message_without_auth: bool,
    message_handler: ?MessageHandler = null,
    bindings: std.ArrayListUnmanaged(Binding) = .empty,
    dialogs: std.ArrayListUnmanaged(Dialog) = .empty,
    transactions: std.ArrayListUnmanaged(TransactionEntry) = .empty,
    client_transactions: std.ArrayListUnmanaged(ClientTransactionEntry) =
        .empty,
    nonces: std.ArrayListUnmanaged(NonceRecord) = .empty,
    replay_records: std.ArrayListUnmanaged(ReplayRecord) = .empty,
    messages: std.ArrayListUnmanaged(MessageRecord) = .empty,
    next_transaction_id: u64 = 1,
    next_client_transaction_id: u64 = 1,
    next_dialog_id: u64 = 1,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        random_seed: [std.Random.DefaultCsprng.secret_seed_length]u8,
    ) !SipEndpoint {
        try validateConfig(config);
        const domain = try allocator.dupe(u8, config.domain);
        errdefer allocator.free(domain);
        const realm = try allocator.dupe(u8, config.realm);
        errdefer allocator.free(realm);
        const contact_uri = if (config.contact_uri.len != 0)
            try allocator.dupe(u8, config.contact_uri)
        else
            try allocator.print("sip:rivulet@{s}", .{config.domain});
        errdefer allocator.free(contact_uri);
        const credentials = try allocator.alloc(Credential, config.credentials.len);
        var copied: usize = 0;
        errdefer {
            freeCredentials(allocator, credentials[0..copied]);
            allocator.free(credentials);
        }
        for (config.credentials) |credential| {
            const username = try allocator.dupe(u8, credential.username);
            errdefer allocator.free(username);
            const password = try allocator.dupe(u8, credential.password);
            errdefer freeSecret(allocator, password);
            credentials[copied] = .{
                .username = username,
                .password = password,
            };
            copied += 1;
        }
        var endpoint: SipEndpoint = .{
            .allocator = allocator,
            .domain = domain,
            .realm = realm,
            .contact_uri = contact_uri,
            .credentials = credentials,
            .random = std.Random.DefaultCsprng.init(random_seed),
            .nonce_ttl_us = config.nonce_ttl_us,
            .minimum_expires_seconds = config.minimum_expires_seconds,
            .default_expires_seconds = config.default_expires_seconds,
            .maximum_expires_seconds = config.maximum_expires_seconds,
            .maximum_bindings = config.maximum_bindings,
            .maximum_bindings_per_aor = config.maximum_bindings_per_aor,
            .maximum_transactions = config.maximum_transactions,
            .maximum_dialogs = config.maximum_dialogs,
            .maximum_nonces = config.maximum_nonces,
            .maximum_replay_records = config.maximum_replay_records,
            .maximum_messages = config.maximum_messages,
            .allow_registered_message_without_auth = config.allow_registered_message_without_auth,
        };
        var random = endpoint.random.random();
        var opaque_bytes: [16]u8 = undefined;
        random.bytes(&opaque_bytes);
        const opaque_hex = std.fmt.bytesToHex(opaque_bytes, .lower);
        @memcpy(endpoint.opaque_value[0..opaque_hex.len], &opaque_hex);
        endpoint.opaque_len = opaque_hex.len;
        return endpoint;
    }

    pub fn deinit(self: *SipEndpoint) void {
        for (self.bindings.items) |*binding| freeBinding(self.allocator, binding);
        self.bindings.deinit(self.allocator);
        for (self.dialogs.items) |*dialog| freeDialog(self.allocator, dialog);
        self.dialogs.deinit(self.allocator);
        for (self.transactions.items) |*entry| {
            if (entry.last_response) |wire| self.allocator.free(wire);
        }
        self.transactions.deinit(self.allocator);
        for (self.client_transactions.items) |*entry| {
            self.allocator.free(entry.request_wire);
        }
        self.client_transactions.deinit(self.allocator);
        self.nonces.deinit(self.allocator);
        self.replay_records.deinit(self.allocator);
        for (self.messages.items) |message| {
            self.allocator.free(message.content_type);
            self.allocator.free(message.body);
        }
        self.messages.deinit(self.allocator);
        freeCredentials(self.allocator, self.credentials);
        self.allocator.free(self.credentials);
        self.allocator.free(self.contact_uri);
        self.allocator.free(self.realm);
        self.allocator.free(self.domain);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.random));
        self.* = undefined;
    }

    pub fn stats(self: *const SipEndpoint) Stats {
        var result = self.stats_state;
        result.active_bindings = self.bindings.items.len;
        result.active_dialogs = self.dialogs.items.len;
        result.active_transactions =
            self.transactions.items.len + self.client_transactions.items.len;
        result.pending_messages = self.messages.items.len;
        result.active_nonces = self.nonces.items.len;
        return result;
    }

    pub fn messageCount(self: *const SipEndpoint) usize {
        return self.messages.items.len;
    }

    pub fn messageBody(self: *const SipEndpoint, index: usize) ?[]const u8 {
        if (index >= self.messages.items.len) return null;
        return self.messages.items[index].body;
    }

    pub fn setMessageHandler(
        self: *SipEndpoint,
        handler: ?MessageHandler,
    ) void {
        self.message_handler = handler;
    }

    pub fn setAllowRegisteredMessageWithoutAuth(
        self: *SipEndpoint,
        allow: bool,
    ) void {
        self.allow_registered_message_without_auth = allow;
    }

    pub fn hasActiveRegistration(
        self: *const SipEndpoint,
        username: []const u8,
        now_us: u64,
    ) bool {
        for (self.bindings.items) |binding| {
            if (binding.expires_at_us <= now_us) continue;
            if (std.mem.eql(u8, binding.aor_user, username)) return true;
        }
        return false;
    }

    fn hasActiveRegistrationFromSource(
        self: *const SipEndpoint,
        username: []const u8,
        transport: Transport,
        route: Route,
        now_us: u64,
    ) bool {
        for (self.bindings.items) |binding| {
            if (binding.expires_at_us <= now_us) continue;
            if (!std.mem.eql(u8, binding.aor_user, username)) continue;
            if (binding.transport != transport) continue;
            if (routeEql(binding.route, route)) return true;
        }
        return false;
    }

    fn latestActiveBinding(
        self: *const SipEndpoint,
        username: []const u8,
        now_us: u64,
    ) ?*const Binding {
        var best: ?*const Binding = null;
        for (self.bindings.items) |*binding| {
            if (binding.expires_at_us <= now_us) continue;
            if (!std.mem.eql(u8, binding.aor_user, username)) continue;
            if (best == null or binding.updated_at_us > best.?.updated_at_us) {
                best = binding;
            }
        }
        return best;
    }

    pub fn startMessageToRegistered(
        self: *SipEndpoint,
        from_user: []const u8,
        to_user: []const u8,
        content_type: []const u8,
        body: []const u8,
        udp_sent_by: ?[]const u8,
        tcp_sent_by: ?[]const u8,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !StartMessageResult {
        if (self.transactions.items.len +
            self.client_transactions.items.len >= self.maximum_transactions)
        {
            return .capacity;
        }
        const binding = self.latestActiveBinding(to_user, now_us) orelse
            return .no_registration;
        const sent_by = switch (binding.transport) {
            .udp => udp_sent_by orelse return .no_registration,
            .tcp => tcp_sent_by orelse return .no_registration,
        };
        if (from_user.len == 0 or to_user.len == 0 or
            content_type.len == 0 or body.len == 0)
        {
            return error.InvalidArgument;
        }

        var random = self.random.random();
        var branch_bytes: [8]u8 = undefined;
        random.bytes(&branch_bytes);
        const branch_hex = std.fmt.bytesToHex(branch_bytes, .lower);
        var tag_bytes: [8]u8 = undefined;
        random.bytes(&tag_bytes);
        const tag_hex = std.fmt.bytesToHex(tag_bytes, .lower);
        var call_bytes: [8]u8 = undefined;
        random.bytes(&call_bytes);
        const call_hex = std.fmt.bytesToHex(call_bytes, .lower);

        var via_buffer: [512]u8 = undefined;
        const via = try std.fmt.bufPrint(
            &via_buffer,
            "SIP/2.0/{s} {s};branch=z9hG4bK{s}",
            .{
                transportName(binding.transport),
                sent_by,
                branch_hex[0..],
            },
        );
        var from_buffer: [512]u8 = undefined;
        const from = try std.fmt.bufPrint(
            &from_buffer,
            "<sip:{s}@{s}>;tag={s}",
            .{ from_user, self.domain, tag_hex[0..] },
        );
        var to_buffer: [512]u8 = undefined;
        const to = try std.fmt.bufPrint(
            &to_buffer,
            "<sip:{s}@{s}>",
            .{ to_user, self.domain },
        );
        var request_uri_buffer: [512]u8 = undefined;
        const request_uri = try std.fmt.bufPrint(
            &request_uri_buffer,
            "sip:{s}@{s}",
            .{ to_user, self.domain },
        );
        var call_id_buffer: [512]u8 = undefined;
        const call_id = try std.fmt.bufPrint(
            &call_id_buffer,
            "{s}@{s}",
            .{ call_hex[0..], self.domain },
        );
        var contact_buffer: [512]u8 = undefined;
        const contact = try std.fmt.bufPrint(
            &contact_buffer,
            "<sip:{s}@{s}>",
            .{ from_user, sent_by },
        );
        const headers = [_]sip.message.Header{
            .{ .name = "Via", .value = via },
            .{ .name = "Max-Forwards", .value = "70" },
            .{ .name = "From", .value = from },
            .{ .name = "To", .value = to },
            .{ .name = "Call-ID", .value = call_id },
            .{ .name = "CSeq", .value = "1 MESSAGE" },
            .{ .name = "Contact", .value = contact },
            .{ .name = "Content-Type", .value = content_type },
        };
        const wire = try sip.message.renderRequest(self.allocator, .{
            .method = "MESSAGE",
            .request_uri = request_uri,
            .headers = &headers,
            .body = body,
        });
        errdefer self.allocator.free(wire);
        var parsed = try sip.message.parseRequest(
            self.allocator,
            wire,
            .{},
        );
        defer parsed.deinit(self.allocator);
        const transaction = try sip.transaction.ClientTransaction.start(
            &parsed,
            .{ .reliable = binding.transport == .tcp },
            now_us,
        );
        try self.client_transactions.append(self.allocator, .{
            .id = self.next_client_transaction_id,
            .route = binding.route,
            .transport = binding.transport,
            .transaction = transaction,
            .request_wire = wire,
        });
        self.next_client_transaction_id +%= 1;
        const index = self.client_transactions.items.len - 1;
        errdefer self.removeClientTransactionAt(index);
        const copy = try self.allocator.dupe(u8, wire);
        errdefer self.allocator.free(copy);
        try outbounds.append(self.allocator, .{
            .route = binding.route,
            .wire = copy,
            .status = 0,
        });
        self.stats_state.client_requests_started += 1;
        return .queued;
    }

    pub fn handleResponse(
        self: *SipEndpoint,
        response: *const sip.message.Response,
        transport: Transport,
        route: Route,
        now_us: u64,
    ) !bool {
        var index = self.client_transactions.items.len;
        while (index > 0) {
            index -= 1;
            const entry = &self.client_transactions.items[index];
            if (entry.transport != transport) continue;
            if (!routeEql(entry.route, route)) continue;
            if (!(entry.transaction.matchesResponse(response) catch false)) {
                continue;
            }
            const action = entry.transaction.handleResponse(
                response,
                now_us,
            ) catch |err| switch (err) {
                error.InvalidTransactionState,
                error.TransactionMismatch,
                => continue,
                else => return err,
            };
            switch (action) {
                .deliver_provisional, .none => return true,
                .deliver_final => {
                    self.stats_state.client_responses_received += 1;
                    self.removeClientTransactionAt(index);
                    return true;
                },
                else => return error.InvalidState,
            }
        }
        return false;
    }

    fn removeClientTransactionAt(self: *SipEndpoint, index: usize) void {
        var entry = self.client_transactions.orderedRemove(index);
        self.allocator.free(entry.request_wire);
        entry.request_wire = undefined;
    }

    pub fn handleRequest(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        transport: Transport,
        route: Route,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        if (!routeMatches(route, transport)) return error.InvalidRoute;
        self.stats_state.requests_received += 1;
        self.pruneExpiredBindings(now_us);
        self.pruneExpiredReplay(now_us);

        request.validate() catch {
            self.stats_state.bad_requests += 1;
            try self.appendDirectResponse(request, route, 400, now_us, outbounds);
            return;
        };
        if (request.methodKind() == .ack) {
            try self.handleAck(request, now_us);
            return;
        }
        if (self.findTransaction(request)) |index| {
            try self.handleTransactionRetransmission(
                index,
                request,
                now_us,
                outbounds,
            );
            return;
        }
        if (self.transactions.items.len +
            self.client_transactions.items.len >= self.maximum_transactions)
        {
            try self.appendDirectResponse(request, route, 503, now_us, outbounds);
            return;
        }
        const transaction = sip.transaction.ServerTransaction.init(request, .{
            .reliable = transport == .tcp,
        }) catch {
            self.stats_state.bad_requests += 1;
            try self.appendDirectResponse(request, route, 400, now_us, outbounds);
            return;
        };
        const index = self.transactions.items.len;
        try self.transactions.append(self.allocator, .{
            .id = self.next_transaction_id,
            .route = route,
            .transaction = transaction,
        });
        self.next_transaction_id +%= 1;
        errdefer self.removeTransactionAt(index);

        switch (request.methodKind()) {
            .register => try self.handleRegister(
                index,
                request,
                transport,
                route,
                now_us,
                outbounds,
            ),
            .invite => try self.handleInvite(
                index,
                request,
                route,
                now_us,
                outbounds,
            ),
            .bye => try self.handleBye(
                index,
                request,
                now_us,
                outbounds,
            ),
            .message => try self.handleMessage(
                index,
                request,
                transport,
                route,
                now_us,
                outbounds,
            ),
            .options => try self.handleOptions(
                index,
                request,
                route,
                now_us,
                outbounds,
            ),
            .ack => return error.InvalidState,
            .cancel, .extension => try self.sendMethodNotAllowed(
                index,
                request,
                now_us,
                outbounds,
            ),
        }
        const entry = &self.transactions.items[index];
        if (entry.transaction.state == .terminated and
            !entry.invite_2xx_pending)
        {
            self.removeTransactionAt(index);
        }
    }

    pub fn pollTimers(
        self: *SipEndpoint,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        self.pruneExpiredBindings(now_us);
        self.pruneExpiredReplay(now_us);
        self.expirePendingDialogs(now_us);

        var index: usize = 0;
        while (index < self.transactions.items.len) {
            const entry = &self.transactions.items[index];
            if (entry.cleanup_at_us) |deadline| {
                if (now_us >= deadline) {
                    self.removeTransactionAt(index);
                    continue;
                }
            }
            const action = try entry.transaction.poll(now_us);
            switch (action) {
                .retransmit_last_response => {
                    if (entry.last_response) |wire| {
                        const copy = try self.allocator.dupe(u8, wire);
                        try outbounds.append(self.allocator, .{
                            .route = entry.route,
                            .wire = copy,
                            .status = entry.last_status,
                        });
                        self.stats_state.retransmissions_sent += 1;
                    }
                },
                .timeout, .none => {},
                .send_response => return error.InvalidState,
            }
            if (self.transactions.items[index].transaction.state ==
                .terminated and
                !self.transactions.items[index].invite_2xx_pending)
            {
                self.removeTransactionAt(index);
                continue;
            }
            index += 1;
        }

        var client_index: usize = 0;
        while (client_index < self.client_transactions.items.len) {
            const entry = &self.client_transactions.items[client_index];
            const action = try entry.transaction.poll(now_us);
            switch (action) {
                .retransmit_request => {
                    const copy = try self.allocator.dupe(
                        u8,
                        entry.request_wire,
                    );
                    try outbounds.append(self.allocator, .{
                        .route = entry.route,
                        .wire = copy,
                        .status = 0,
                    });
                    self.stats_state.client_retransmissions_sent += 1;
                },
                .timeout => {
                    self.stats_state.client_timeouts += 1;
                    self.removeClientTransactionAt(client_index);
                    continue;
                },
                .none => {},
                else => return error.InvalidState,
            }
            if (self.client_transactions.items[client_index].transaction.state ==
                .terminated)
            {
                self.removeClientTransactionAt(client_index);
                continue;
            }
            client_index += 1;
        }
    }

    pub fn nextTimerDeadlineUs(self: *const SipEndpoint) ?u64 {
        var earliest: ?u64 = null;
        for (self.transactions.items) |entry| {
            considerDeadline(&earliest, entry.cleanup_at_us);
            considerDeadline(
                &earliest,
                entry.transaction.retransmit_deadline_us,
            );
            considerDeadline(&earliest, entry.transaction.timeout_deadline_us);
            considerDeadline(&earliest, entry.transaction.linger_deadline_us);
        }
        for (self.dialogs.items) |dialog| {
            if (!dialog.confirmed) {
                considerDeadline(&earliest, dialog.ack_deadline_us);
            }
        }
        for (self.client_transactions.items) |entry| {
            considerDeadline(
                &earliest,
                entry.transaction.retransmit_deadline_us,
            );
            considerDeadline(&earliest, entry.transaction.timeout_deadline_us);
            considerDeadline(&earliest, entry.transaction.cleanup_deadline_us);
        }
        return earliest;
    }

    fn handleRegister(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        transport: Transport,
        route: Route,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const request_uri = sip.uri.parse(request.request_uri) catch {
            return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        };
        if (request_uri.scheme != .sip or
            !hostEql(request_uri.host, self.domain))
        {
            return self.sendFinal(
                index,
                request,
                404,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }

        const to_uri_text = extractAddressUri(request.header("To").?) catch
            return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        const to_uri = sip.uri.parse(to_uri_text) catch
            return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        if (to_uri.scheme != .sip or to_uri.user == null or
            !hostEql(to_uri.host, self.domain))
        {
            return self.sendFinal(
                index,
                request,
                404,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }

        switch (try self.authenticate(request, now_us)) {
            .bad_request => return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            ),
            .challenge => |stale| return self.sendChallenge(
                index,
                request,
                stale,
                now_us,
                outbounds,
            ),
            .authorized => |credential| {
                if (!std.mem.eql(
                    u8,
                    credential.username,
                    to_uri.user.?,
                )) {
                    return self.sendFinal(
                        index,
                        request,
                        403,
                        null,
                        &.{},
                        "",
                        now_us,
                        outbounds,
                    );
                }
            },
        }

        var contacts: std.ArrayListUnmanaged(ContactSpec) = .empty;
        defer contacts.deinit(self.allocator);
        var wildcard = false;
        const contact_error = try self.parseRegisterContacts(
            request,
            &contacts,
            &wildcard,
        );
        if (contact_error) |status| {
            return self.sendRegisterError(
                index,
                request,
                status,
                now_us,
                outbounds,
            );
        }
        if (wildcard or contacts.items.len != 0) {
            const update_error = try self.applyRegistration(
                request,
                to_uri.user.?,
                to_uri.host,
                contacts.items,
                wildcard,
                transport,
                route,
                now_us,
            );
            if (update_error) |status| {
                return self.sendRegisterError(
                    index,
                    request,
                    status,
                    now_us,
                    outbounds,
                );
            }
        }
        try self.sendRegisterSuccess(
            index,
            request,
            to_uri.user.?,
            to_uri.host,
            now_us,
            outbounds,
        );
    }

    fn handleInvite(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        route: Route,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        _ = route;
        if (!try self.requestTargetIsDomain(request)) {
            return self.sendFinal(
                index,
                request,
                404,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        switch (try self.authenticate(request, now_us)) {
            .bad_request => return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            ),
            .challenge => |stale| return self.sendChallenge(
                index,
                request,
                stale,
                now_us,
                outbounds,
            ),
            .authorized => {},
        }
        if (request.header("Contact") == null) {
            return self.sendFinal(
                index,
                request,
                400,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        if (request.body.len != 0) {
            return self.sendFinal(
                index,
                request,
                415,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        if ((try sip.headers.extractTag(request.header("To").?)) != null) {
            return self.sendFinal(
                index,
                request,
                501,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        if (self.dialogs.items.len >= self.maximum_dialogs) {
            return self.sendFinal(
                index,
                request,
                486,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }

        const local_tag = self.generateTag();
        const dialog_id = try self.createPendingDialog(
            request,
            local_tag.slice(),
            self.transactions.items[index].id,
            now_us,
        );
        errdefer self.removeDialogById(dialog_id);

        try self.sendFinal(
            index,
            request,
            100,
            null,
            &.{},
            "",
            now_us,
            outbounds,
        );
        const extra = [_]sip.message.Header{.{
            .name = "Contact",
            .value = self.contact_uri,
        }};
        try self.sendFinal(
            index,
            request,
            200,
            local_tag.slice(),
            &extra,
            "",
            now_us,
            outbounds,
        );
        const entry = &self.transactions.items[index];
        entry.invite_2xx_pending = true;
        entry.cleanup_at_us = saturatingAdd(now_us, ack_timeout_us);
        entry.linked_dialog_id = dialog_id;
        self.stats_state.invites_accepted += 1;
    }

    fn handleBye(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const call_id = request.header("Call-ID").?;
        const from_tag = (sip.headers.extractTag(
            request.header("From").?,
        ) catch return self.sendDialogError(
            index,
            request,
            400,
            now_us,
            outbounds,
        )) orelse return self.sendDialogError(
            index,
            request,
            400,
            now_us,
            outbounds,
        );
        const to_tag = (sip.headers.extractTag(
            request.header("To").?,
        ) catch return self.sendDialogError(
            index,
            request,
            400,
            now_us,
            outbounds,
        )) orelse return self.sendDialogError(
            index,
            request,
            481,
            now_us,
            outbounds,
        );
        const cseq = request.cseq() catch return self.sendDialogError(
            index,
            request,
            400,
            now_us,
            outbounds,
        );
        const dialog_index = self.findDialog(
            call_id,
            from_tag,
            to_tag,
        ) orelse return self.sendDialogError(
            index,
            request,
            481,
            now_us,
            outbounds,
        );
        const dialog = &self.dialogs.items[dialog_index];
        if (!dialog.confirmed) {
            return self.sendDialogError(
                index,
                request,
                481,
                now_us,
                outbounds,
            );
        }
        if (cseq.sequence <= dialog.remote_cseq) {
            return self.sendDialogError(
                index,
                request,
                500,
                now_us,
                outbounds,
            );
        }
        try self.sendFinal(
            index,
            request,
            200,
            dialog.localTag(),
            &.{},
            "",
            now_us,
            outbounds,
        );
        dialog.remote_cseq = cseq.sequence;
        self.stats_state.byes_accepted += 1;
        self.removeDialogAt(dialog_index);
    }

    fn handleMessage(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        transport: Transport,
        route: Route,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        if (!try self.requestTargetIsDomain(request)) {
            return self.sendFinal(
                index,
                request,
                404,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        var authenticated_user: []const u8 = undefined;
        var registered = false;
        if (request.header("Authorization") == null and
            self.allow_registered_message_without_auth)
        {
            const from_value = request.header("From") orelse
                return self.sendChallenge(
                    index,
                    request,
                    false,
                    now_us,
                    outbounds,
                );
            const from_text = extractAddressUri(from_value) catch
                return self.sendChallenge(
                    index,
                    request,
                    false,
                    now_us,
                    outbounds,
                );
            const from_uri = sip.uri.parse(from_text) catch
                return self.sendChallenge(
                    index,
                    request,
                    false,
                    now_us,
                    outbounds,
                );
            const user = from_uri.user orelse return self.sendChallenge(
                index,
                request,
                false,
                now_us,
                outbounds,
            );
            if (from_uri.scheme != .sip or
                !hostEql(from_uri.host, self.domain) or
                !self.hasActiveRegistrationFromSource(
                    user,
                    transport,
                    route,
                    now_us,
                ))
            {
                return self.sendChallenge(
                    index,
                    request,
                    false,
                    now_us,
                    outbounds,
                );
            }
            authenticated_user = user;
            registered = true;
        } else {
            switch (try self.authenticate(request, now_us)) {
                .bad_request => return self.sendFinal(
                    index,
                    request,
                    400,
                    null,
                    &.{},
                    "",
                    now_us,
                    outbounds,
                ),
                .challenge => |stale| return self.sendChallenge(
                    index,
                    request,
                    stale,
                    now_us,
                    outbounds,
                ),
                .authorized => |credential| {
                    authenticated_user = credential.username;
                    registered = self.hasActiveRegistration(
                        credential.username,
                        now_us,
                    );
                },
            }
        }
        if (self.message_handler) |handler| {
            const context: MessageContext = .{
                .request = request,
                .authenticated_user = authenticated_user,
                .registered = registered,
                .content_type = request.header("Content-Type"),
                .body = request.body,
                .now_us = now_us,
            };
            const decision = handler.handle(handler.context, &context);
            const status: u16 = switch (decision) {
                .accept => 200,
                .bad_request => 400,
                .forbidden => 403,
                .unsupported_media_type => 415,
                .service_unavailable => 503,
            };
            try self.sendFinal(
                index,
                request,
                status,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
            if (decision == .accept) {
                self.stats_state.messages_received += 1;
            }
            return;
        }
        if (self.messages.items.len >= self.maximum_messages or
            self.maximum_messages == 0)
        {
            return self.sendFinal(
                index,
                request,
                503,
                null,
                &.{},
                "",
                now_us,
                outbounds,
            );
        }
        try self.messages.ensureUnusedCapacity(self.allocator, 1);
        const content_type = try self.allocator.dupe(
            u8,
            request.header("Content-Type") orelse "",
        );
        errdefer self.allocator.free(content_type);
        const body = try self.allocator.dupe(u8, request.body);
        errdefer self.allocator.free(body);
        try self.sendFinal(
            index,
            request,
            200,
            null,
            &.{},
            "",
            now_us,
            outbounds,
        );
        self.messages.appendAssumeCapacity(.{
            .content_type = content_type,
            .body = body,
        });
        self.stats_state.messages_received += 1;
    }

    fn handleOptions(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        route: Route,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        _ = route;
        const extra = [_]sip.message.Header{.{
            .name = "Allow",
            .value = allow_header_value,
        }};
        try self.sendFinal(
            index,
            request,
            200,
            null,
            &extra,
            "",
            now_us,
            outbounds,
        );
    }

    fn sendMethodNotAllowed(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const extra = [_]sip.message.Header{.{
            .name = "Allow",
            .value = allow_header_value,
        }};
        try self.sendFinal(
            index,
            request,
            405,
            null,
            &extra,
            "",
            now_us,
            outbounds,
        );
    }

    fn sendDialogError(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        status: u16,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        try self.sendFinal(
            index,
            request,
            status,
            null,
            &.{},
            "",
            now_us,
            outbounds,
        );
    }

    fn sendRegisterError(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        status: u16,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        if (status == 423) {
            var min_expires_buffer: [16]u8 = undefined;
            const min_expires = try std.fmt.bufPrint(
                &min_expires_buffer,
                "{d}",
                .{self.minimum_expires_seconds},
            );
            const extra = [_]sip.message.Header{.{
                .name = "Min-Expires",
                .value = min_expires,
            }};
            return self.sendFinal(
                index,
                request,
                423,
                null,
                &extra,
                "",
                now_us,
                outbounds,
            );
        }
        return self.sendFinal(
            index,
            request,
            status,
            null,
            &.{},
            "",
            now_us,
            outbounds,
        );
    }

    fn sendChallenge(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        stale: bool,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        var nonce = try self.issueNonce(now_us);
        const sha256_challenge = try sip.digest.renderChallenge(
            self.allocator,
            .{
                .realm = self.realm,
                .nonce = nonce.slice(),
                .opaque_value = self.opaqueValue(),
                .algorithm = .sha256,
                .qop = .{ .offered = true, .auth = true },
                .stale = stale,
            },
        );
        defer self.allocator.free(sha256_challenge);
        const md5_challenge = try sip.digest.renderChallenge(
            self.allocator,
            .{
                .realm = self.realm,
                .nonce = nonce.slice(),
                .opaque_value = self.opaqueValue(),
                .algorithm = .md5,
                .qop = .{ .offered = true, .auth = true },
                .stale = stale,
            },
        );
        defer self.allocator.free(md5_challenge);
        const extra = [_]sip.message.Header{
            .{ .name = "WWW-Authenticate", .value = sha256_challenge },
            .{ .name = "WWW-Authenticate", .value = md5_challenge },
        };
        self.stats_state.unauthorized += 1;
        try self.sendFinal(
            index,
            request,
            401,
            null,
            &extra,
            "",
            now_us,
            outbounds,
        );
    }

    fn sendFinal(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        status: u16,
        preferred_tag: ?[]const u8,
        extra_headers: []const sip.message.Header,
        body: []const u8,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const wire = try self.renderResponse(
            request,
            status,
            preferred_tag,
            extra_headers,
            body,
        );
        errdefer self.allocator.free(wire);
        var parsed = try sip.message.parseResponse(
            self.allocator,
            wire,
            .{},
        );
        defer parsed.deinit(self.allocator);
        const action = try self.transactions.items[index].transaction
            .sendResponse(&parsed, now_us);
        if (action != .send_response) return error.InvalidState;

        const cached = try self.allocator.dupe(u8, wire);
        const entry = &self.transactions.items[index];
        if (entry.last_response) |old| self.allocator.free(old);
        entry.last_response = cached;
        entry.last_status = status;
        try outbounds.append(self.allocator, .{
            .route = entry.route,
            .wire = wire,
            .status = status,
        });
        self.stats_state.responses_scheduled += 1;
    }

    fn appendDirectResponse(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        route: Route,
        status: u16,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const wire = self.renderResponse(
            request,
            status,
            null,
            &.{},
            "",
        ) catch return;
        try outbounds.append(self.allocator, .{
            .route = route,
            .wire = wire,
            .status = status,
        });
        self.stats_state.responses_scheduled += 1;
        _ = now_us;
    }

    fn renderResponse(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        status: u16,
        preferred_tag: ?[]const u8,
        extra_headers: []const sip.message.Header,
        body: []const u8,
    ) ![]u8 {
        const via = request.header("Via") orelse
            return error.MissingRequiredHeader;
        _ = via;
        const from = request.header("From") orelse
            return error.MissingRequiredHeader;
        const to = request.header("To") orelse
            return error.MissingRequiredHeader;
        const call_id = request.header("Call-ID") orelse
            return error.MissingRequiredHeader;
        const cseq = request.header("CSeq") orelse
            return error.MissingRequiredHeader;

        var generated = TagBuffer{};
        const to_value = try self.buildToValue(
            to,
            status,
            preferred_tag,
            &generated,
        );
        defer if (to_value.owned) self.allocator.free(to_value.value);

        var headers: std.ArrayListUnmanaged(sip.message.Header) = .empty;
        defer headers.deinit(self.allocator);
        var vias = request.headersNamed("Via");
        while (vias.next()) |header| {
            try headers.append(self.allocator, header);
        }
        try headers.append(self.allocator, .{
            .name = "From",
            .value = from,
        });
        try headers.append(self.allocator, .{
            .name = "To",
            .value = to_value.value,
        });
        try headers.append(self.allocator, .{
            .name = "Call-ID",
            .value = call_id,
        });
        try headers.append(self.allocator, .{
            .name = "CSeq",
            .value = cseq,
        });
        for (extra_headers) |header| {
            try headers.append(self.allocator, header);
        }
        return sip.message.renderResponse(self.allocator, .{
            .status = status,
            .reason = sip.message.reasonPhrase(status),
            .headers = headers.items,
            .body = body,
        });
    }

    const ToValue = struct {
        value: []const u8,
        owned: bool,
    };

    fn buildToValue(
        self: *SipEndpoint,
        original: []const u8,
        status: u16,
        preferred_tag: ?[]const u8,
        generated: *TagBuffer,
    ) !ToValue {
        if (status <= 100) return .{ .value = original, .owned = false };
        const existing = sip.headers.extractTag(original) catch null;
        if (existing != null) {
            return .{ .value = original, .owned = false };
        }
        var chosen: []const u8 = undefined;
        if (preferred_tag) |tag| {
            chosen = tag;
        } else {
            generated.* = self.generateTag();
            chosen = generated.slice();
        }
        const trimmed = std.mem.trim(u8, original, " \t");
        const value = try self.allocator.print(
            "{s};tag={s}",
            .{ trimmed, chosen },
        );
        return .{ .value = value, .owned = true };
    }

    fn appendDirectRetransmission(
        self: *SipEndpoint,
        route: Route,
        wire: []const u8,
        status: u16,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const copy = try self.allocator.dupe(u8, wire);
        try outbounds.append(self.allocator, .{
            .route = route,
            .wire = copy,
            .status = status,
        });
        self.stats_state.retransmissions_sent += 1;
    }

    fn handleTransactionRetransmission(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        const entry = &self.transactions.items[index];
        if (entry.transaction.state == .terminated) {
            if (entry.invite_2xx_pending) {
                if (entry.last_response) |wire| {
                    try self.appendDirectRetransmission(
                        entry.route,
                        wire,
                        entry.last_status,
                        outbounds,
                    );
                }
            }
            return;
        }
        const action = entry.transaction.handleRequest(
            request,
            now_us,
        ) catch |err| switch (err) {
            error.InvalidTransactionState => return,
            else => return err,
        };
        switch (action) {
            .retransmit_last_response => {
                if (entry.last_response) |wire| {
                    try self.appendDirectRetransmission(
                        entry.route,
                        wire,
                        entry.last_status,
                        outbounds,
                    );
                }
            },
            .none => {},
            else => return error.InvalidState,
        }
    }

    fn handleAck(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        now_us: u64,
    ) !void {
        var index = self.transactions.items.len;
        while (index > 0) {
            index -= 1;
            if (!self.transactions.items[index].transaction.invite) continue;
            _ = self.transactions.items[index].transaction.handleAck(
                request,
                now_us,
            ) catch continue;
            if (self.transactions.items[index].transaction.state ==
                .terminated and
                !self.transactions.items[index].invite_2xx_pending)
            {
                self.removeTransactionAt(index);
            }
            return;
        }

        const call_id = request.header("Call-ID") orelse return;
        const from = request.header("From") orelse return;
        const to = request.header("To") orelse return;
        const from_tag = (sip.headers.extractTag(from) catch return) orelse
            return;
        const to_tag = (sip.headers.extractTag(to) catch return) orelse return;
        const cseq = request.cseq() catch return;
        const dialog_index = self.findDialog(
            call_id,
            from_tag,
            to_tag,
        ) orelse return;
        const dialog = &self.dialogs.items[dialog_index];
        if (dialog.confirmed or cseq.sequence != dialog.remote_cseq) return;
        dialog.confirmed = true;
        dialog.ack_deadline_us = null;
        const transaction_id = dialog.invite_transaction_id;
        if (self.findTransactionById(transaction_id)) |transaction_index| {
            self.removeTransactionAt(transaction_index);
        }
        self.stats_state.dialog_acks += 1;
    }

    fn authenticate(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        now_us: u64,
    ) !AuthOutcome {
        const authorization = request.header("Authorization") orelse
            return .{ .challenge = false };
        if (request.headerCount("Authorization") != 1) return .bad_request;
        var parsed = sip.digest.parseCredentials(
            self.allocator,
            authorization,
        ) catch return .{ .challenge = false };
        defer parsed.deinit();
        const parsed_credentials = &parsed.credentials;
        if (parsed_credentials.username.len > max_username_bytes) {
            return .{ .challenge = false };
        }
        if (parsed_credentials.algorithm != .md5 and
            parsed_credentials.algorithm != .sha256)
        {
            return .{ .challenge = false };
        }
        if (!std.mem.eql(u8, parsed_credentials.uri, request.request_uri)) {
            return .{ .challenge = false };
        }
        const nonce = self.lookupNonce(parsed_credentials.nonce, now_us);
        switch (nonce) {
            .unknown => return .{ .challenge = false },
            .expired => return .{ .challenge = true },
            .valid => {},
        }
        const credential = self.findCredential(parsed_credentials.username) orelse
            return .{ .challenge = false };
        const challenge: sip.digest.Challenge = .{
            .realm = self.realm,
            .nonce = parsed_credentials.nonce,
            .opaque_value = self.opaqueValue(),
            .algorithm = parsed_credentials.algorithm,
            .qop = .{ .offered = true, .auth = true },
        };
        const verified = sip.digest.verifyCredentials(
            parsed_credentials,
            &challenge,
            credential.username,
            credential.password,
            request.method,
            request.body,
        ) catch false;
        if (!verified) return .{ .challenge = false };
        const cnonce = parsed_credentials.cnonce orelse "";
        if (cnonce.len > max_cnonce_bytes) return .{ .challenge = false };
        const nonce_count = parsed_credentials.nonce_count orelse 1;
        if (self.replayRejected(
            parsed_credentials.nonce,
            credential.username,
            cnonce,
            nonce_count,
        )) {
            return .{ .challenge = true };
        }
        try self.recordReplay(
            parsed_credentials.nonce,
            credential.username,
            cnonce,
            nonce_count,
            now_us,
        );
        return .{ .authorized = credential };
    }

    fn parseRegisterContacts(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        contacts: *std.ArrayListUnmanaged(ContactSpec),
        wildcard: *bool,
    ) !?u16 {
        var expires_header: ?u32 = null;
        var expires_count: usize = 0;
        var expires_iterator = request.headersNamed("Expires");
        while (expires_iterator.next()) |header| {
            expires_count += 1;
            if (expires_count > 1) return 400;
            expires_header = parseDeltaSeconds(header.value) catch return 400;
        }

        var contact_count: usize = 0;
        var wildcard_count: usize = 0;
        var interval_too_brief = false;
        var iterator = request.headersNamed("Contact");
        while (iterator.next()) |header| {
            const trimmed_header = std.mem.trim(u8, header.value, " \t");
            if (trimmed_header.len != 0 and
                trimmed_header[trimmed_header.len - 1] == ',')
            {
                return 400;
            }
            var cursor: usize = 0;
            while (nextHeaderValue(header.value, &cursor)) |raw| {
                const value = std.mem.trim(u8, raw, " \t");
                if (value.len == 0) return 400;
                contact_count += 1;
                if (contact_count > max_contacts_per_request) return 400;
                if (std.mem.eql(u8, value, "*")) {
                    wildcard_count += 1;
                    continue;
                }
                if (wildcard_count != 0) return 400;
                const contact = parseContactValue(value) catch return 400;
                if (contact.uri.len > max_contact_uri_bytes) return 400;
                if (contacts.items.len >= self.maximum_bindings_per_aor) {
                    return 400;
                }
                const requested = contact.expires_seconds orelse
                    expires_header orelse
                    self.default_expires_seconds;
                if (requested > 0 and requested < 3_600 and
                    requested < self.minimum_expires_seconds)
                {
                    interval_too_brief = true;
                }
                const effective = if (requested == 0)
                    0
                else
                    @min(requested, self.maximum_expires_seconds);
                try contacts.append(self.allocator, .{
                    .uri = contact.uri,
                    .expires_seconds = effective,
                });
            }
        }
        if (contact_count == 0) return null;
        if (wildcard_count != 0) {
            if (wildcard_count != 1 or contact_count != 1 or
                expires_header == null or expires_header.? != 0)
            {
                return 400;
            }
            wildcard.* = true;
            return null;
        }
        if (interval_too_brief) return 423;
        var first: usize = 0;
        while (first < contacts.items.len) : (first += 1) {
            var second = first + 1;
            while (second < contacts.items.len) : (second += 1) {
                if (contactUriEqual(
                    contacts.items[first].uri,
                    contacts.items[second].uri,
                )) {
                    return 400;
                }
            }
        }
        return null;
    }

    fn applyRegistration(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        aor_user: []const u8,
        aor_host: []const u8,
        contacts: []const ContactSpec,
        wildcard: bool,
        transport: Transport,
        route: Route,
        now_us: u64,
    ) !?u16 {
        const call_id = request.header("Call-ID").?;
        const cseq = try request.cseq();
        if (wildcard) {
            for (self.bindings.items) |binding| {
                if (!bindingMatchesAor(binding, aor_user, aor_host)) continue;
                if (std.mem.eql(u8, binding.call_id, call_id) and
                    cseq.sequence <= binding.cseq)
                {
                    return 400;
                }
            }
            try self.removeBindingsForAor(aor_user, aor_host);
            return null;
        }

        var final_total = self.bindings.items.len;
        var final_aor: usize = 0;
        for (self.bindings.items) |binding| {
            if (bindingMatchesAor(binding, aor_user, aor_host)) {
                final_aor += 1;
            }
        }
        for (contacts) |contact| {
            const existing = self.findBindingForAorUri(
                aor_user,
                aor_host,
                contact.uri,
            );
            if (existing) |binding| {
                if (std.mem.eql(u8, binding.call_id, call_id) and
                    cseq.sequence <= binding.cseq)
                {
                    return 400;
                }
                if (contact.expires_seconds == 0) {
                    final_total -= 1;
                    final_aor -= 1;
                }
            } else if (contact.expires_seconds != 0) {
                final_total += 1;
                final_aor += 1;
            }
        }
        if (final_total > self.maximum_bindings or
            final_aor > self.maximum_bindings_per_aor)
        {
            return 503;
        }

        var replacement: std.ArrayListUnmanaged(Binding) = .empty;
        errdefer freeBindingList(self.allocator, &replacement);
        for (self.bindings.items) |binding| {
            if (bindingMatchesAor(binding, aor_user, aor_host)) {
                var replaced = false;
                for (contacts) |contact| {
                    if (contactUriEqual(binding.contact_uri, contact.uri)) {
                        replaced = true;
                        break;
                    }
                }
                if (replaced) continue;
            }
            try replacement.append(
                self.allocator,
                try cloneBinding(self.allocator, binding),
            );
        }
        for (contacts) |contact| {
            if (contact.expires_seconds == 0) {
                self.stats_state.registrations_removed += 1;
                continue;
            }
            const expires_at_us = saturatingAdd(
                now_us,
                @as(u64, contact.expires_seconds) * std.time.us_per_s,
            );
            var binding = try createBinding(
                self.allocator,
                aor_user,
                aor_host,
                contact.uri,
                call_id,
                cseq.sequence,
                expires_at_us,
                transport,
                route,
                now_us,
            );
            errdefer freeBinding(self.allocator, &binding);
            try replacement.append(self.allocator, binding);
            self.stats_state.registrations_updated += 1;
        }
        for (self.bindings.items) |*binding| {
            freeBinding(self.allocator, binding);
        }
        self.bindings.deinit(self.allocator);
        self.bindings = replacement;
        replacement = .empty;
        return null;
    }

    fn sendRegisterSuccess(
        self: *SipEndpoint,
        index: usize,
        request: *const sip.message.Request,
        aor_user: []const u8,
        aor_host: []const u8,
        now_us: u64,
        outbounds: *std.ArrayListUnmanaged(Outbound),
    ) !void {
        var allocated: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (allocated.items) |value| self.allocator.free(value);
            allocated.deinit(self.allocator);
        }
        var extra: std.ArrayListUnmanaged(sip.message.Header) = .empty;
        defer extra.deinit(self.allocator);
        for (self.bindings.items) |binding| {
            if (!bindingMatchesAor(binding, aor_user, aor_host)) continue;
            if (binding.expires_at_us <= now_us) continue;
            const remaining_us = binding.expires_at_us - now_us;
            const remaining_seconds = @divCeil(
                remaining_us,
                std.time.us_per_s,
            );
            const clamped: u32 = @intCast(@min(
                remaining_seconds,
                @as(u64, std.math.maxInt(u32)),
            ));
            const value = try self.allocator.print(
                "<{s}>;expires={d}",
                .{ binding.contact_uri, clamped },
            );
            try allocated.append(self.allocator, value);
            try extra.append(self.allocator, .{
                .name = "Contact",
                .value = value,
            });
        }
        try self.sendFinal(
            index,
            request,
            200,
            null,
            extra.items,
            "",
            now_us,
            outbounds,
        );
    }

    fn createPendingDialog(
        self: *SipEndpoint,
        request: *const sip.message.Request,
        local_tag: []const u8,
        transaction_id: u64,
        now_us: u64,
    ) !u64 {
        const call_id = try self.allocator.dupe(
            u8,
            request.header("Call-ID").?,
        );
        errdefer self.allocator.free(call_id);
        const remote_tag = try self.allocator.dupe(
            u8,
            (try sip.headers.extractTag(request.header("From").?)).?,
        );
        errdefer self.allocator.free(remote_tag);
        if (local_tag.len > max_tag_bytes or
            call_id.len > max_call_id_bytes or
            remote_tag.len > max_tag_bytes)
        {
            return error.InvalidState;
        }
        const cseq = try request.cseq();
        const id = self.next_dialog_id;
        var dialog: Dialog = .{
            .id = id,
            .call_id = call_id,
            .remote_tag = remote_tag,
            .remote_cseq = cseq.sequence,
            .invite_transaction_id = transaction_id,
            .ack_deadline_us = saturatingAdd(now_us, ack_timeout_us),
        };
        @memcpy(dialog.local_tag[0..local_tag.len], local_tag);
        dialog.local_tag_len = @intCast(local_tag.len);
        try self.dialogs.append(self.allocator, dialog);
        self.next_dialog_id +%= 1;
        return id;
    }

    fn findDialog(
        self: *const SipEndpoint,
        call_id: []const u8,
        remote_tag: []const u8,
        local_tag: []const u8,
    ) ?usize {
        for (self.dialogs.items, 0..) |dialog, index| {
            if (std.mem.eql(u8, dialog.call_id, call_id) and
                std.mem.eql(u8, dialog.remote_tag, remote_tag) and
                std.mem.eql(u8, dialog.localTag(), local_tag))
            {
                return index;
            }
        }
        return null;
    }

    fn findTransaction(
        self: *const SipEndpoint,
        request: *const sip.message.Request,
    ) ?usize {
        for (self.transactions.items, 0..) |*entry, index| {
            if (entry.transaction.matchesRequest(request) catch false) {
                return index;
            }
        }
        return null;
    }

    fn findTransactionById(
        self: *const SipEndpoint,
        id: u64,
    ) ?usize {
        for (self.transactions.items, 0..) |entry, index| {
            if (entry.id == id) return index;
        }
        return null;
    }

    fn removeTransactionAt(self: *SipEndpoint, index: usize) void {
        var entry = self.transactions.orderedRemove(index);
        if (entry.last_response) |wire| self.allocator.free(wire);
        entry.last_response = null;
    }

    fn removeDialogAt(self: *SipEndpoint, index: usize) void {
        var dialog = self.dialogs.orderedRemove(index);
        freeDialog(self.allocator, &dialog);
    }

    fn removeDialogById(self: *SipEndpoint, id: u64) void {
        for (self.dialogs.items, 0..) |dialog, index| {
            if (dialog.id == id) {
                self.removeDialogAt(index);
                return;
            }
        }
    }

    fn expirePendingDialogs(self: *SipEndpoint, now_us: u64) void {
        var index: usize = 0;
        while (index < self.dialogs.items.len) {
            const dialog = &self.dialogs.items[index];
            if (!dialog.confirmed and dialog.ack_deadline_us != null and
                now_us >= dialog.ack_deadline_us.?)
            {
                const transaction_id = dialog.invite_transaction_id;
                self.removeDialogAt(index);
                if (self.findTransactionById(transaction_id)) |tx_index| {
                    self.removeTransactionAt(tx_index);
                }
                self.stats_state.expired_dialogs += 1;
                continue;
            }
            index += 1;
        }
    }

    fn pruneExpiredBindings(self: *SipEndpoint, now_us: u64) void {
        var index: usize = 0;
        while (index < self.bindings.items.len) {
            if (self.bindings.items[index].expires_at_us <= now_us) {
                var binding = self.bindings.orderedRemove(index);
                freeBinding(self.allocator, &binding);
                self.stats_state.expired_bindings += 1;
                continue;
            }
            index += 1;
        }
    }

    fn pruneExpiredReplay(self: *SipEndpoint, now_us: u64) void {
        var index: usize = 0;
        while (index < self.replay_records.items.len) {
            if (self.replay_records.items[index].expires_at_us <= now_us) {
                _ = self.replay_records.swapRemove(index);
                continue;
            }
            index += 1;
        }
    }

    fn removeBindingsForAor(
        self: *SipEndpoint,
        aor_user: []const u8,
        aor_host: []const u8,
    ) !void {
        var index: usize = 0;
        while (index < self.bindings.items.len) {
            if (bindingMatchesAor(
                self.bindings.items[index],
                aor_user,
                aor_host,
            )) {
                var binding = self.bindings.orderedRemove(index);
                freeBinding(self.allocator, &binding);
                self.stats_state.registrations_removed += 1;
                continue;
            }
            index += 1;
        }
    }

    fn findBindingForAorUri(
        self: *const SipEndpoint,
        aor_user: []const u8,
        aor_host: []const u8,
        contact_uri: []const u8,
    ) ?*const Binding {
        for (self.bindings.items) |*binding| {
            if (bindingMatchesAor(binding.*, aor_user, aor_host) and
                contactUriEqual(binding.contact_uri, contact_uri))
            {
                return binding;
            }
        }
        return null;
    }

    fn issueNonce(self: *SipEndpoint, now_us: u64) !NonceToken {
        if (self.nonces.items.len >= self.maximum_nonces) {
            self.pruneOldNonces(1);
        }
        if (self.nonces.items.len >= self.maximum_nonces) {
            _ = self.nonces.orderedRemove(0);
        }
        var random = self.random.random();
        var raw: [16]u8 = undefined;
        random.bytes(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        var token = NonceToken{};
        @memcpy(token.value[0..hex.len], &hex);
        token.len = @intCast(hex.len);
        try self.nonces.append(self.allocator, .{
            .value = token.value,
            .len = token.len,
            .expires_at_us = saturatingAdd(now_us, self.nonce_ttl_us),
        });
        return token;
    }

    fn pruneOldNonces(self: *SipEndpoint, needed: usize) void {
        while (self.nonces.items.len + needed > self.maximum_nonces and
            self.nonces.items.len != 0)
        {
            _ = self.nonces.orderedRemove(0);
        }
    }

    const NonceLookup = enum {
        valid,
        expired,
        unknown,
    };

    fn lookupNonce(
        self: *const SipEndpoint,
        nonce: []const u8,
        now_us: u64,
    ) NonceLookup {
        for (self.nonces.items) |record| {
            if (std.mem.eql(u8, record.slice(), nonce)) {
                if (now_us >= record.expires_at_us) return .expired;
                return .valid;
            }
        }
        return .unknown;
    }

    fn findCredential(
        self: *const SipEndpoint,
        username: []const u8,
    ) ?*const Credential {
        for (self.credentials) |*credential| {
            if (std.mem.eql(u8, credential.username, username)) {
                return credential;
            }
        }
        return null;
    }

    fn replayRejected(
        self: *const SipEndpoint,
        nonce: []const u8,
        username: []const u8,
        cnonce: []const u8,
        nonce_count: u32,
    ) bool {
        for (self.replay_records.items) |record| {
            if (std.mem.eql(
                u8,
                record.nonce[0..record.nonce_len],
                nonce,
            ) and std.mem.eql(
                u8,
                record.username[0..record.username_len],
                username,
            ) and std.mem.eql(
                u8,
                record.cnonce[0..record.cnonce_len],
                cnonce,
            )) {
                return nonce_count <= record.max_nonce_count;
            }
        }
        return false;
    }

    fn recordReplay(
        self: *SipEndpoint,
        nonce: []const u8,
        username: []const u8,
        cnonce: []const u8,
        nonce_count: u32,
        now_us: u64,
    ) !void {
        for (self.replay_records.items) |*record| {
            if (std.mem.eql(
                u8,
                record.nonce[0..record.nonce_len],
                nonce,
            ) and std.mem.eql(
                u8,
                record.username[0..record.username_len],
                username,
            ) and std.mem.eql(
                u8,
                record.cnonce[0..record.cnonce_len],
                cnonce,
            )) {
                record.max_nonce_count = nonce_count;
                return;
            }
        }
        if (self.replay_records.items.len >= self.maximum_replay_records) {
            _ = self.replay_records.orderedRemove(0);
        }
        var record: ReplayRecord = .{
            .expires_at_us = saturatingAdd(now_us, self.nonce_ttl_us),
        };
        @memcpy(record.nonce[0..nonce.len], nonce);
        record.nonce_len = @intCast(nonce.len);
        @memcpy(record.username[0..username.len], username);
        record.username_len = @intCast(username.len);
        @memcpy(record.cnonce[0..cnonce.len], cnonce);
        record.cnonce_len = @intCast(cnonce.len);
        record.max_nonce_count = nonce_count;
        try self.replay_records.append(self.allocator, record);
    }

    fn opaqueValue(self: *const SipEndpoint) []const u8 {
        return self.opaque_value[0..self.opaque_len];
    }

    fn requestTargetIsDomain(
        self: *const SipEndpoint,
        request: *const sip.message.Request,
    ) !bool {
        const uri = sip.uri.parse(request.request_uri) catch return false;
        return uri.scheme == .sip and hostEql(uri.host, self.domain);
    }

    fn generateTag(self: *SipEndpoint) TagBuffer {
        var random = self.random.random();
        var raw: [8]u8 = undefined;
        random.bytes(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        var buffer = TagBuffer{};
        @memcpy(buffer.bytes[0..hex.len], &hex);
        buffer.len = @intCast(hex.len);
        return buffer;
    }
};

const TagBuffer = struct {
    bytes: [max_tag_bytes]u8 = undefined,
    len: u8 = 0,

    fn slice(self: *const TagBuffer) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn routeMatches(route: Route, transport: Transport) bool {
    return switch (route) {
        .udp => transport == .udp,
        .tcp => transport == .tcp,
    };
}

fn validateConfig(config: Config) !void {
    if (config.domain.len == 0 or config.domain.len > 255 or
        config.realm.len == 0 or config.realm.len > 128 or
        config.credentials.len == 0 or
        config.credentials.len > 64)
    {
        return error.InvalidConfig;
    }
    if (!std.ascii.isAlphanumeric(config.domain[0]) or
        !std.ascii.isAlphanumeric(config.domain[config.domain.len - 1]))
    {
        return error.InvalidConfig;
    }
    for (config.domain) |character| {
        if (!std.ascii.isAlphanumeric(character) and
            character != '-' and character != '.')
        {
            return error.InvalidConfig;
        }
    }
    if (config.contact_uri.len != 0) {
        if (config.contact_uri.len > max_contact_uri_bytes) {
            return error.InvalidConfig;
        }
        const contact = sip.uri.parse(config.contact_uri) catch
            return error.InvalidConfig;
        if (contact.scheme != .sip) return error.InvalidConfig;
    }
    if (config.nonce_ttl_us == 0 or
        config.minimum_expires_seconds == 0 or
        config.minimum_expires_seconds > 3_600 or
        config.default_expires_seconds < config.minimum_expires_seconds or
        config.maximum_expires_seconds < config.default_expires_seconds or
        config.maximum_expires_seconds > 86_400)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_bindings == 0 or
        config.maximum_bindings_per_aor == 0 or
        config.maximum_bindings_per_aor > config.maximum_bindings or
        config.maximum_transactions == 0 or
        config.maximum_transactions > 4_096 or
        config.maximum_dialogs == 0 or
        config.maximum_dialogs > 2_048 or
        config.maximum_nonces == 0 or
        config.maximum_nonces > 4_096 or
        config.maximum_replay_records == 0 or
        config.maximum_replay_records > 16_384 or
        config.maximum_messages > 1_024)
    {
        return error.InvalidConfig;
    }
    for (config.credentials, 0..) |credential, index| {
        if (credential.username.len == 0 or
            credential.username.len > max_username_bytes or
            credential.password.len == 0 or
            credential.password.len > 512)
        {
            return error.InvalidConfig;
        }
        for (config.credentials[0..index]) |other| {
            if (std.mem.eql(u8, credential.username, other.username)) {
                return error.InvalidConfig;
            }
        }
    }
}

fn freeCredentials(
    allocator: std.mem.Allocator,
    credentials: []Credential,
) void {
    for (credentials) |credential| {
        allocator.free(credential.username);
        freeSecret(allocator, credential.password);
    }
}

fn freeSecret(allocator: std.mem.Allocator, bytes: []const u8) void {
    if (bytes.len != 0) std.crypto.secureZero(u8, @constCast(bytes));
    allocator.free(bytes);
}

fn freeBinding(allocator: std.mem.Allocator, binding: *Binding) void {
    allocator.free(binding.aor_user);
    allocator.free(binding.aor_host);
    allocator.free(binding.contact_uri);
    allocator.free(binding.call_id);
    binding.* = undefined;
}

fn freeBindingList(
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(Binding),
) void {
    for (list.items) |*binding| freeBinding(allocator, binding);
    list.deinit(allocator);
    list.* = .empty;
}

fn freeDialog(allocator: std.mem.Allocator, dialog: *Dialog) void {
    allocator.free(dialog.call_id);
    allocator.free(dialog.remote_tag);
    dialog.* = undefined;
}

fn cloneBinding(
    allocator: std.mem.Allocator,
    source: Binding,
) !Binding {
    return createBinding(
        allocator,
        source.aor_user,
        source.aor_host,
        source.contact_uri,
        source.call_id,
        source.cseq,
        source.expires_at_us,
        source.transport,
        source.route,
        source.updated_at_us,
    );
}

fn createBinding(
    allocator: std.mem.Allocator,
    aor_user: []const u8,
    aor_host: []const u8,
    contact_uri: []const u8,
    call_id: []const u8,
    cseq: u32,
    expires_at_us: u64,
    transport: Transport,
    route: Route,
    updated_at_us: u64,
) !Binding {
    const owned_user = try allocator.dupe(u8, aor_user);
    errdefer allocator.free(owned_user);
    const owned_host = try allocator.dupe(u8, aor_host);
    errdefer allocator.free(owned_host);
    const owned_contact = try allocator.dupe(u8, contact_uri);
    errdefer allocator.free(owned_contact);
    const owned_call_id = try allocator.dupe(u8, call_id);
    errdefer allocator.free(owned_call_id);
    return .{
        .aor_user = owned_user,
        .aor_host = owned_host,
        .contact_uri = owned_contact,
        .call_id = owned_call_id,
        .cseq = cseq,
        .expires_at_us = expires_at_us,
        .route = route,
        .transport = transport,
        .updated_at_us = updated_at_us,
    };
}

fn bindingMatchesAor(
    binding: Binding,
    aor_user: []const u8,
    aor_host: []const u8,
) bool {
    return std.mem.eql(u8, binding.aor_user, aor_user) and
        hostEql(binding.aor_host, aor_host);
}

fn hostEql(left: []const u8, right: []const u8) bool {
    return std.ascii.eqlIgnoreCase(left, right);
}

fn routeEql(left: Route, right: Route) bool {
    return switch (left) {
        .udp => |left_address| switch (right) {
            .udp => |right_address| left_address.eql(&right_address),
            .tcp => false,
        },
        .tcp => |left_id| switch (right) {
            .tcp => |right_id| left_id == right_id,
            .udp => false,
        },
    };
}

fn transportName(transport: Transport) []const u8 {
    return switch (transport) {
        .udp => "UDP",
        .tcp => "TCP",
    };
}

fn contactUriEqual(left_raw: []const u8, right_raw: []const u8) bool {
    const left = sip.uri.parse(left_raw) catch return false;
    const right = sip.uri.parse(right_raw) catch return false;
    if (left.scheme != right.scheme or left.ipv6 != right.ipv6) return false;
    if (!optionalEql(left.user, right.user)) return false;
    if (!optionalEql(left.password, right.password)) return false;
    if (!hostEql(left.host, right.host)) return false;
    if (effectivePort(left) != effectivePort(right)) return false;
    if (!std.ascii.eqlIgnoreCase(left.parameters, right.parameters)) {
        return false;
    }
    return std.ascii.eqlIgnoreCase(left.headers, right.headers);
}

fn effectivePort(uri: sip.uri.Uri) u16 {
    if (uri.port) |port| return port;
    return if (uri.scheme == .sips) 5061 else 5060;
}

fn optionalEql(left: ?[]const u8, right: ?[]const u8) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, left.?, right.?);
}

fn extractAddressUri(value: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, value, " \t");
    if (findAddressAngles(trimmed)) |angles| {
        const inner = std.mem.trim(
            u8,
            trimmed[angles.open + 1 .. angles.close],
            " \t",
        );
        if (inner.len == 0) return error.InvalidUri;
        return inner;
    } else if (hasUnquotedAngleOpen(trimmed)) {
        return error.InvalidUri;
    }
    const semicolon = std.mem.indexOfScalar(u8, trimmed, ';') orelse
        trimmed.len;
    const uri = std.mem.trim(u8, trimmed[0..semicolon], " \t");
    if (uri.len == 0) return error.InvalidUri;
    return uri;
}

fn parseContactValue(raw: []const u8) !ParsedContact {
    const value = std.mem.trim(u8, raw, " \t");
    if (value.len == 0) return error.InvalidHeaderValue;
    var uri_text: []const u8 = undefined;
    var parameters: []const u8 = "";
    if (findAddressAngles(value)) |angles| {
        uri_text = std.mem.trim(
            u8,
            value[angles.open + 1 .. angles.close],
            " \t",
        );
        parameters = std.mem.trim(u8, value[angles.close + 1 ..], " \t");
        if (parameters.len != 0 and parameters[0] != ';') {
            return error.InvalidHeaderValue;
        }
    } else if (hasUnquotedAngleOpen(value)) {
        return error.InvalidHeaderValue;
    } else {
        const param_start = findContactParamStart(value);
        uri_text = std.mem.trim(
            u8,
            value[0 .. param_start orelse value.len],
            " \t",
        );
        parameters = if (param_start) |position| value[position..] else "";
    }
    if (uri_text.len == 0 or uri_text.len > max_contact_uri_bytes) {
        return error.InvalidHeaderValue;
    }
    const parsed = sip.uri.parse(uri_text) catch
        return error.InvalidHeaderValue;
    _ = parsed;
    var expires_seconds: ?u32 = null;
    if (sip.headers.findParameter(parameters, "expires")) |value_text| {
        expires_seconds = parseDeltaSeconds(value_text) catch
            return error.InvalidHeaderValue;
    }
    return .{
        .uri = uri_text,
        .expires_seconds = expires_seconds,
    };
}

const AddressAngles = struct {
    open: usize,
    close: usize,
};

fn findAddressAngles(value: []const u8) ?AddressAngles {
    var index: usize = 0;
    var in_quotes = false;
    while (index < value.len) : (index += 1) {
        const character = value[index];
        if (in_quotes) {
            if (character == '\\' and index + 1 < value.len) {
                index += 1;
            } else if (character == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (character == '"') {
            in_quotes = true;
            continue;
        }
        if (character != '<') continue;
        const close = std.mem.indexOfScalarPos(
            u8,
            value,
            index + 1,
            '>',
        ) orelse return null;
        return .{ .open = index, .close = close };
    }
    return null;
}

fn hasUnquotedAngleOpen(value: []const u8) bool {
    var index: usize = 0;
    var in_quotes = false;
    while (index < value.len) : (index += 1) {
        const character = value[index];
        if (in_quotes) {
            if (character == '\\' and index + 1 < value.len) {
                index += 1;
            } else if (character == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (character == '"') {
            in_quotes = true;
        } else if (character == '<') {
            return true;
        }
    }
    return false;
}

fn findContactParamStart(value: []const u8) ?usize {
    var index: usize = 0;
    while (index < value.len) {
        const character = value[index];
        if (character == '"') {
            index += 1;
            while (index < value.len) : (index += 1) {
                if (value[index] == '\\' and index + 1 < value.len) {
                    index += 1;
                } else if (value[index] == '"') {
                    index += 1;
                    break;
                }
            }
            continue;
        }
        if (character != ';') {
            index += 1;
            continue;
        }
        const parameter_start = index;
        const name_start = index + 1;
        var name_end = name_start;
        while (name_end < value.len and
            value[name_end] != '=' and value[name_end] != ';')
        {
            name_end += 1;
        }
        const name = std.mem.trim(u8, value[name_start..name_end], " \t");
        if (std.ascii.eqlIgnoreCase(name, "expires") or
            std.ascii.eqlIgnoreCase(name, "q"))
        {
            return parameter_start;
        }
        index = name_end;
        while (index < value.len) : (index += 1) {
            if (value[index] == '"') {
                index += 1;
                while (index < value.len) : (index += 1) {
                    if (value[index] == '\\' and index + 1 < value.len) {
                        index += 1;
                    } else if (value[index] == '"') {
                        break;
                    }
                }
                continue;
            }
            if (value[index] == ';') break;
        }
    }
    return null;
}

fn nextHeaderValue(text: []const u8, cursor: *usize) ?[]const u8 {
    if (cursor.* >= text.len) return null;
    const start = cursor.*;
    var index = start;
    var in_quotes = false;
    var angle_depth: usize = 0;
    while (index < text.len) : (index += 1) {
        const character = text[index];
        if (in_quotes) {
            if (character == '\\' and index + 1 < text.len) {
                index += 1;
            } else if (character == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (character == '"') {
            in_quotes = true;
        } else if (character == '<') {
            angle_depth += 1;
        } else if (character == '>' and angle_depth != 0) {
            angle_depth -= 1;
        } else if (character == ',' and angle_depth == 0) {
            cursor.* = index + 1;
            return text[start..index];
        }
    }
    cursor.* = text.len;
    return text[start..];
}

fn parseDeltaSeconds(text: []const u8) !u32 {
    const trimmed = std.mem.trim(u8, text, " \t");
    if (trimmed.len == 0 or trimmed.len > 10) return error.InvalidHeaderValue;
    for (trimmed) |character| {
        if (!std.ascii.isDigit(character)) return error.InvalidHeaderValue;
    }
    return std.fmt.parseInt(u32, trimmed, 10) catch
        return error.InvalidHeaderValue;
}

fn saturatingAdd(left: u64, right: u64) u64 {
    return left +| right;
}

fn considerDeadline(earliest: *?u64, candidate: ?u64) void {
    const value = candidate orelse return;
    if (earliest.* == null or value < earliest.*.?) earliest.* = value;
}

const TestRequestSpec = struct {
    method: []const u8,
    request_uri: []const u8 = "sip:example.com",
    branch: []const u8,
    cseq: u32,
    call_id: []const u8 = "call-1@client.example.com",
    from: []const u8 = "<sip:alice@example.com>;tag=client-tag",
    to: []const u8 = "<sip:alice@example.com>",
    via_transport: []const u8 = "UDP",
    extra_headers: []const sip.message.Header = &.{},
    content_type: ?[]const u8 = null,
    body: []const u8 = "",
};

fn testRequest(
    allocator: std.mem.Allocator,
    spec: TestRequestSpec,
) !sip.message.Request {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/{s} 127.0.0.1:5060;branch={s}",
        .{ spec.via_transport, spec.branch },
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} {s}",
        .{ spec.cseq, spec.method },
    );
    var headers: [32]sip.message.Header = undefined;
    var count: usize = 0;
    headers[count] = .{ .name = "Via", .value = via };
    count += 1;
    headers[count] = .{ .name = "Max-Forwards", .value = "70" };
    count += 1;
    headers[count] = .{ .name = "To", .value = spec.to };
    count += 1;
    headers[count] = .{ .name = "From", .value = spec.from };
    count += 1;
    headers[count] = .{ .name = "Call-ID", .value = spec.call_id };
    count += 1;
    headers[count] = .{ .name = "CSeq", .value = cseq };
    count += 1;
    for (spec.extra_headers) |header| {
        if (count >= headers.len) return error.TooManyHeaders;
        headers[count] = header;
        count += 1;
    }
    if (spec.content_type) |content_type| {
        headers[count] = .{ .name = "Content-Type", .value = content_type };
        count += 1;
    }
    const wire = try sip.message.renderRequest(allocator, .{
        .method = spec.method,
        .request_uri = spec.request_uri,
        .headers = headers[0..count],
        .body = spec.body,
    });
    errdefer allocator.free(wire);
    const parsed = try sip.message.parseRequest(allocator, wire, .{});
    allocator.free(wire);
    return parsed;
}

fn resetOutbounds(
    allocator: std.mem.Allocator,
    outbounds: *std.ArrayListUnmanaged(Outbound),
) void {
    for (outbounds.items) |item| allocator.free(item.wire);
    outbounds.deinit(allocator);
    outbounds.* = .empty;
}

fn parseOutboundResponse(
    allocator: std.mem.Allocator,
    item: Outbound,
) !sip.message.Response {
    var response = try sip.message.parseResponse(
        allocator,
        item.wire,
        .{},
    );
    errdefer response.deinit(allocator);
    try response.validate();
    return response;
}

fn dispatchSingleResponse(
    allocator: std.mem.Allocator,
    endpoint: *SipEndpoint,
    request: *const sip.message.Request,
    transport: Transport,
    now_us: u64,
) !sip.message.Response {
    var outbounds: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &outbounds);
    const route: Route = if (transport == .udp)
        .{ .udp = .{ .ip4 = .loopback(5060) } }
    else
        .{ .tcp = 7 };
    try endpoint.handleRequest(
        request,
        transport,
        route,
        now_us,
        &outbounds,
    );
    if (outbounds.items.len != 1) return error.ExpectedSingleResponse;
    return parseOutboundResponse(allocator, outbounds.items[0]);
}

fn dispatchExpectNone(
    allocator: std.mem.Allocator,
    endpoint: *SipEndpoint,
    request: *const sip.message.Request,
    transport: Transport,
    now_us: u64,
) !void {
    var outbounds: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &outbounds);
    const route: Route = if (transport == .udp)
        .{ .udp = .{ .ip4 = .loopback(5060) } }
    else
        .{ .tcp = 7 };
    try endpoint.handleRequest(
        request,
        transport,
        route,
        now_us,
        &outbounds,
    );
    if (outbounds.items.len != 0) return error.ExpectedNoResponse;
}

fn authorizationFromResponse(
    allocator: std.mem.Allocator,
    response: *const sip.message.Response,
    username: []const u8,
    password: []const u8,
    method: []const u8,
    uri: []const u8,
    cnonce: []const u8,
    nonce_count: u32,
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
                .username = username,
                .password = password,
                .method = method,
                .uri = uri,
                .cnonce = cnonce,
                .nonce_count = nonce_count,
            },
        );
    }
    return error.TestExpectedSha256Challenge;
}

fn expectStatus(response: sip.message.Response, status: u16) !void {
    if (response.status != status) return error.UnexpectedStatus;
}

const MessageProbe = struct {
    calls: usize = 0,
    last_registered: bool = false,
    last_user: []const u8 = "",
    decision: MessageDecision = .accept,

    fn handler(self: *MessageProbe) MessageHandler {
        return .{ .context = self, .handle = handle };
    }

    fn handle(
        context: *anyopaque,
        message: *const MessageContext,
    ) MessageDecision {
        const self: *MessageProbe = @ptrCast(@alignCast(context));
        self.calls += 1;
        self.last_registered = message.registered;
        self.last_user = message.authenticated_user;
        return self.decision;
    }
};

test "SIP endpoint REGISTER challenge, binding, query, remove and replay" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
            .minimum_expires_seconds = 60,
            .default_expires_seconds = 600,
            .maximum_expires_seconds = 3_600,
        },
        @splat(0x11),
    );
    defer endpoint.deinit();

    var register = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKreg1",
        .cseq = 1,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "3600" },
        },
    });
    defer register.deinit(allocator);
    var challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &register,
        .udp,
        1_000_000,
    );
    defer challenge.deinit(allocator);
    try expectStatus(challenge, 401);
    try std.testing.expectEqual(
        @as(usize, 2),
        challenge.headerCount("WWW-Authenticate"),
    );

    const auth1 = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "client-nonce-1",
        1,
    );
    defer allocator.free(auth1);
    var register_auth = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKreg2",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "3600" },
            .{ .name = "Authorization", .value = auth1 },
        },
    });
    defer register_auth.deinit(allocator);
    var success = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &register_auth,
        .udp,
        2_000_000,
    );
    defer success.deinit(allocator);
    try expectStatus(success, 200);
    try std.testing.expectEqual(
        @as(usize, 1),
        success.headerCount("Contact"),
    );
    try std.testing.expect(
        std.mem.indexOf(u8, success.header("Contact").?, "expires=3600") !=
            null,
    );

    const auth2 = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "client-nonce-1",
        2,
    );
    defer allocator.free(auth2);
    var query = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKreg3",
        .cseq = 3,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{ .name = "Authorization", .value = auth2 },
        },
    });
    defer query.deinit(allocator);
    var query_response = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &query,
        .udp,
        2_100_000,
    );
    defer query_response.deinit(allocator);
    try expectStatus(query_response, 200);
    try std.testing.expectEqual(
        @as(usize, 1),
        query_response.headerCount("Contact"),
    );

    var replay_request = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKreg4",
        .cseq = 4,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{ .name = "Authorization", .value = auth2 },
        },
    });
    defer replay_request.deinit(allocator);
    var replay = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &replay_request,
        .udp,
        2_200_000,
    );
    defer replay.deinit(allocator);
    try expectStatus(replay, 401);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            replay.header("WWW-Authenticate").?,
            "stale=true",
        ) != null,
    );

    const auth3 = try authorizationFromResponse(
        allocator,
        &replay,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "client-nonce-2",
        1,
    );
    defer allocator.free(auth3);
    var remove = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKreg5",
        .cseq = 5,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>;expires=0",
            },
            .{ .name = "Authorization", .value = auth3 },
        },
    });
    defer remove.deinit(allocator);
    var removed = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &remove,
        .udp,
        2_300_000,
    );
    defer removed.deinit(allocator);
    try expectStatus(removed, 200);
    try std.testing.expectEqual(
        @as(usize, 0),
        removed.headerCount("Contact"),
    );
    try std.testing.expectEqual(@as(usize, 0), endpoint.stats().active_bindings);
}

test "SIP endpoint rejects bad credentials, policy violations and wildcard" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
            .minimum_expires_seconds = 60,
            .default_expires_seconds = 600,
            .maximum_expires_seconds = 3_600,
        },
        @splat(0x22),
    );
    defer endpoint.deinit();

    var initial = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy1",
        .cseq = 1,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "30" },
        },
    });
    defer initial.deinit(allocator);
    var challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &initial,
        .udp,
        1_000_000,
    );
    defer challenge.deinit(allocator);
    try expectStatus(challenge, 401);

    const wrong_auth = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "wrong",
        "REGISTER",
        "sip:example.com",
        "wrong-1",
        1,
    );
    defer allocator.free(wrong_auth);
    var wrong_request = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy2",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = wrong_auth },
        },
    });
    defer wrong_request.deinit(allocator);
    var wrong_response = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &wrong_request,
        .udp,
        1_100_000,
    );
    defer wrong_response.deinit(allocator);
    try expectStatus(wrong_response, 401);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            wrong_response.header("WWW-Authenticate").?,
            "stale=true",
        ) == null,
    );

    const bob_auth = try authorizationFromResponse(
        allocator,
        &wrong_response,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "bob-1",
        1,
    );
    defer allocator.free(bob_auth);
    var bob_register = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy3",
        .cseq = 3,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:bob@client.example.com>",
            },
            .{ .name = "Authorization", .value = bob_auth },
        },
    });
    defer bob_register.deinit(allocator);
    var forbidden = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &bob_register,
        .udp,
        1_200_000,
    );
    defer forbidden.deinit(allocator);
    try expectStatus(forbidden, 403);

    const brief_auth = try authorizationFromResponse(
        allocator,
        &wrong_response,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "brief-1",
        1,
    );
    defer allocator.free(brief_auth);
    var brief = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy4",
        .cseq = 4,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "30" },
            .{ .name = "Authorization", .value = brief_auth },
        },
    });
    defer brief.deinit(allocator);
    var too_brief = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &brief,
        .udp,
        1_300_000,
    );
    defer too_brief.deinit(allocator);
    try expectStatus(too_brief, 423);
    try std.testing.expectEqualStrings(
        "60",
        too_brief.header("Min-Expires").?,
    );

    const cap_auth = try authorizationFromResponse(
        allocator,
        &wrong_response,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "cap-1",
        1,
    );
    defer allocator.free(cap_auth);
    var register_cap = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy5",
        .cseq = 5,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "7200" },
            .{ .name = "Authorization", .value = cap_auth },
        },
    });
    defer register_cap.deinit(allocator);
    var capped = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &register_cap,
        .udp,
        1_400_000,
    );
    defer capped.deinit(allocator);
    try expectStatus(capped, 200);
    try std.testing.expect(
        std.mem.indexOf(u8, capped.header("Contact").?, "expires=3600") !=
            null,
    );

    const lower_auth = try authorizationFromResponse(
        allocator,
        &wrong_response,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "lower-1",
        1,
    );
    defer allocator.free(lower_auth);
    var lower = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy6",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Expires", .value = "600" },
            .{ .name = "Authorization", .value = lower_auth },
        },
    });
    defer lower.deinit(allocator);
    var out_of_order = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &lower,
        .udp,
        1_500_000,
    );
    defer out_of_order.deinit(allocator);
    try expectStatus(out_of_order, 400);
    try std.testing.expectEqual(@as(usize, 1), endpoint.stats().active_bindings);

    const wildcard_auth = try authorizationFromResponse(
        allocator,
        &wrong_response,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "wildcard-1",
        1,
    );
    defer allocator.free(wildcard_auth);
    var wildcard = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKpolicy7",
        .cseq = 7,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "*" },
            .{ .name = "Expires", .value = "0" },
            .{ .name = "Authorization", .value = wildcard_auth },
        },
    });
    defer wildcard.deinit(allocator);
    var cleared = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &wildcard,
        .udp,
        1_600_000,
    );
    defer cleared.deinit(allocator);
    try expectStatus(cleared, 200);
    try std.testing.expectEqual(
        @as(usize, 0),
        cleared.headerCount("Contact"),
    );
}

test "SIP endpoint INVITE, ACK, BYE and pending-ACK expiry" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
            .contact_uri = "sip:rivulet@example.com",
        },
        @splat(0x33),
    );
    defer endpoint.deinit();

    var invite = try testRequest(allocator, .{
        .method = "INVITE",
        .branch = "z9hG4bKinvite1",
        .cseq = 1,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
        },
    });
    defer invite.deinit(allocator);
    var challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &invite,
        .udp,
        1_000_000,
    );
    defer challenge.deinit(allocator);
    try expectStatus(challenge, 401);

    var retransmissions: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &retransmissions);
    try endpoint.pollTimers(1_500_000, &retransmissions);
    try std.testing.expectEqual(@as(usize, 1), retransmissions.items.len);
    var retransmitted = try parseOutboundResponse(
        allocator,
        retransmissions.items[0],
    );
    defer retransmitted.deinit(allocator);
    try expectStatus(retransmitted, 401);
    resetOutbounds(allocator, &retransmissions);

    const ack_wire = try sip.message.renderAckForNon2xx(
        allocator,
        &invite,
        &challenge,
    );
    defer allocator.free(ack_wire);
    var ack = try sip.message.parseRequest(allocator, ack_wire, .{});
    defer ack.deinit(allocator);
    try dispatchExpectNone(allocator, &endpoint, &ack, .udp, 1_600_000);
    try endpoint.pollTimers(2_000_000, &retransmissions);
    try std.testing.expectEqual(@as(usize, 0), retransmissions.items.len);

    const auth = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "INVITE",
        "sip:example.com",
        "invite-cnonce",
        1,
    );
    defer allocator.free(auth);
    var accepted_invite = try testRequest(allocator, .{
        .method = "INVITE",
        .branch = "z9hG4bKinvite2",
        .cseq = 2,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = auth },
        },
    });
    defer accepted_invite.deinit(allocator);
    var invite_out: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &invite_out);
    try endpoint.handleRequest(
        &accepted_invite,
        .udp,
        .{ .udp = .{ .ip4 = .loopback(5060) } },
        2_000_000,
        &invite_out,
    );
    try std.testing.expectEqual(@as(usize, 2), invite_out.items.len);
    var trying = try parseOutboundResponse(allocator, invite_out.items[0]);
    defer trying.deinit(allocator);
    try expectStatus(trying, 100);
    var ok = try parseOutboundResponse(allocator, invite_out.items[1]);
    defer ok.deinit(allocator);
    try expectStatus(ok, 200);
    try std.testing.expect(ok.header("Contact") != null);
    const response_to = ok.header("To").?;
    try std.testing.expect(
        (try sip.headers.extractTag(response_to)) != null,
    );

    var duplicate_invite = try testRequest(allocator, .{
        .method = "INVITE",
        .branch = "z9hG4bKinvite2",
        .cseq = 2,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = auth },
        },
    });
    defer duplicate_invite.deinit(allocator);
    var duplicate_response = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &duplicate_invite,
        .udp,
        2_100_000,
    );
    defer duplicate_response.deinit(allocator);
    try expectStatus(duplicate_response, 200);

    var ack2 = try testRequest(allocator, .{
        .method = "ACK",
        .request_uri = "sip:rivulet@example.com",
        .branch = "z9hG4bKack2",
        .cseq = 2,
        .to = response_to,
    });
    defer ack2.deinit(allocator);
    try dispatchExpectNone(allocator, &endpoint, &ack2, .udp, 2_200_000);
    try std.testing.expectEqual(@as(u64, 1), endpoint.stats().dialog_acks);

    var bye = try testRequest(allocator, .{
        .method = "BYE",
        .request_uri = "sip:rivulet@example.com",
        .branch = "z9hG4bKbye1",
        .cseq = 3,
        .to = response_to,
    });
    defer bye.deinit(allocator);
    var bye_ok = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &bye,
        .udp,
        2_300_000,
    );
    defer bye_ok.deinit(allocator);
    try expectStatus(bye_ok, 200);
    try std.testing.expectEqual(@as(usize, 0), endpoint.stats().active_dialogs);

    var missing_dialog = try testRequest(allocator, .{
        .method = "BYE",
        .request_uri = "sip:rivulet@example.com",
        .branch = "z9hG4bKbye2",
        .cseq = 4,
        .to = response_to,
    });
    defer missing_dialog.deinit(allocator);
    var not_found = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &missing_dialog,
        .udp,
        2_400_000,
    );
    defer not_found.deinit(allocator);
    try expectStatus(not_found, 481);

    const expiry_auth = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "INVITE",
        "sip:example.com",
        "expiry-cnonce",
        1,
    );
    defer allocator.free(expiry_auth);
    var expiry_invite = try testRequest(allocator, .{
        .method = "INVITE",
        .branch = "z9hG4bKinvite3",
        .cseq = 1,
        .call_id = "expire@client.example.com",
        .from = "<sip:alice@example.com>;tag=expire-tag",
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = expiry_auth },
        },
    });
    defer expiry_invite.deinit(allocator);
    var expiry_out: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &expiry_out);
    try endpoint.handleRequest(
        &expiry_invite,
        .udp,
        .{ .udp = .{ .ip4 = .loopback(5060) } },
        3_000_000,
        &expiry_out,
    );
    try std.testing.expectEqual(@as(usize, 2), expiry_out.items.len);
    try endpoint.pollTimers(35_000_000, &retransmissions);
    try std.testing.expectEqual(@as(usize, 0), endpoint.stats().active_dialogs);
    try std.testing.expect(endpoint.stats().expired_dialogs >= 1);
}

test "SIP endpoint MESSAGE, OPTIONS, errors and reliable TCP cleanup" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
        },
        @splat(0x44),
    );
    defer endpoint.deinit();

    var options = try testRequest(allocator, .{
        .method = "OPTIONS",
        .branch = "z9hG4bKoptions1",
        .cseq = 1,
        .to = "<sip:example.com>",
    });
    defer options.deinit(allocator);
    var options_ok = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &options,
        .udp,
        1_000_000,
    );
    defer options_ok.deinit(allocator);
    try expectStatus(options_ok, 200);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            options_ok.header("Allow").?,
            "MESSAGE",
        ) != null,
    );

    var message = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKmessage1",
        .cseq = 1,
        .to = "<sip:bob@example.com>",
        .content_type = "text/plain",
        .body = "hello over sip",
    });
    defer message.deinit(allocator);
    var message_challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &message,
        .udp,
        1_100_000,
    );
    defer message_challenge.deinit(allocator);
    try expectStatus(message_challenge, 401);

    const message_auth = try authorizationFromResponse(
        allocator,
        &message_challenge,
        "alice",
        "secret",
        "MESSAGE",
        "sip:example.com",
        "message-cnonce",
        1,
    );
    defer allocator.free(message_auth);
    var message_auth_request = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKmessage2",
        .cseq = 2,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{ .name = "Authorization", .value = message_auth },
        },
        .content_type = "text/plain",
        .body = "hello over sip",
    });
    defer message_auth_request.deinit(allocator);
    var message_ok = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &message_auth_request,
        .udp,
        1_200_000,
    );
    defer message_ok.deinit(allocator);
    try expectStatus(message_ok, 200);
    try std.testing.expectEqual(@as(usize, 1), endpoint.messageCount());
    try std.testing.expectEqualStrings(
        "hello over sip",
        endpoint.messageBody(0).?,
    );

    var unsupported = try testRequest(allocator, .{
        .method = "PUBLISH",
        .branch = "z9hG4bKpublish1",
        .cseq = 1,
        .to = "<sip:example.com>",
    });
    defer unsupported.deinit(allocator);
    var method_error = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &unsupported,
        .udp,
        1_300_000,
    );
    defer method_error.deinit(allocator);
    try expectStatus(method_error, 405);
    try std.testing.expect(method_error.header("Allow") != null);

    const bad_wire =
        "INVITE sip:example.com SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bKbad\r\n" ++
        "From: <sip:alice@example.com>;tag=1\r\n" ++
        "To: <sip:bob@example.com>\r\n" ++
        "Call-ID: bad-request\r\n" ++
        "CSeq: 1 INVITE\r\n\r\n";
    var bad_request = try sip.message.parseRequest(
        allocator,
        bad_wire,
        .{},
    );
    defer bad_request.deinit(allocator);
    var bad_response = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &bad_request,
        .udp,
        1_400_000,
    );
    defer bad_response.deinit(allocator);
    try expectStatus(bad_response, 400);

    const tcp_auth = try authorizationFromResponse(
        allocator,
        &message_challenge,
        "alice",
        "secret",
        "MESSAGE",
        "sip:example.com",
        "tcp-cnonce",
        1,
    );
    defer allocator.free(tcp_auth);
    var tcp_message = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKmessage3",
        .cseq = 3,
        .via_transport = "TCP",
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{ .name = "Authorization", .value = tcp_auth },
        },
        .content_type = "text/plain",
        .body = "tcp message",
    });
    defer tcp_message.deinit(allocator);
    const before_tcp = endpoint.stats().active_transactions;
    var tcp_ok = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &tcp_message,
        .tcp,
        1_500_000,
    );
    defer tcp_ok.deinit(allocator);
    try expectStatus(tcp_ok, 200);
    try std.testing.expectEqual(
        before_tcp,
        endpoint.stats().active_transactions,
    );
}

test "SIP endpoint invokes MESSAGE handler and supports registered source auth" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
            .allow_registered_message_without_auth = true,
        },
        @splat(0x88),
    );
    defer endpoint.deinit();
    var probe: MessageProbe = .{};
    endpoint.setMessageHandler(probe.handler());

    var register = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKprobe-reg-1",
        .cseq = 1,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
        },
    });
    defer register.deinit(allocator);
    var challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &register,
        .udp,
        1_000_000,
    );
    defer challenge.deinit(allocator);
    const auth = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "probe-reg",
        1,
    );
    defer allocator.free(auth);
    var authenticated = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKprobe-reg-2",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = auth },
        },
    });
    defer authenticated.deinit(allocator);
    var registered = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &authenticated,
        .udp,
        1_100_000,
    );
    defer registered.deinit(allocator);
    try expectStatus(registered, 200);

    var message = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKprobe-msg-1",
        .cseq = 1,
        .call_id = "probe-message@client.example.com",
        .to = "<sip:bob@example.com>",
        .content_type = "text/plain",
        .body = "same-source message",
    });
    defer message.deinit(allocator);
    var accepted = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &message,
        .udp,
        1_200_000,
    );
    defer accepted.deinit(allocator);
    try expectStatus(accepted, 200);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expect(probe.last_registered);
    try std.testing.expectEqualStrings("alice", probe.last_user);
    try std.testing.expectEqual(@as(usize, 0), endpoint.messageCount());

    var wrong_source_message = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKprobe-msg-wrong-source",
        .cseq = 1,
        .call_id = "probe-message-wrong-source@client.example.com",
        .to = "<sip:bob@example.com>",
        .content_type = "text/plain",
        .body = "wrong source message",
    });
    defer wrong_source_message.deinit(allocator);
    var outbounds: std.ArrayListUnmanaged(Outbound) = .empty;
    defer resetOutbounds(allocator, &outbounds);
    try endpoint.handleRequest(
        &wrong_source_message,
        .udp,
        .{ .udp = .{ .ip4 = .loopback(5061) } },
        1_300_000,
        &outbounds,
    );
    try std.testing.expectEqual(@as(usize, 1), outbounds.items.len);
    var wrong_source = try parseOutboundResponse(
        allocator,
        outbounds.items[0],
    );
    defer wrong_source.deinit(allocator);
    try expectStatus(wrong_source, 401);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);

    resetOutbounds(allocator, &outbounds);
    probe.decision = .unsupported_media_type;
    var message2 = try testRequest(allocator, .{
        .method = "MESSAGE",
        .branch = "z9hG4bKprobe-msg-2",
        .cseq = 2,
        .call_id = "probe-message-2@client.example.com",
        .to = "<sip:bob@example.com>",
        .content_type = "text/plain",
        .body = "unsupported handler decision",
    });
    defer message2.deinit(allocator);
    var unsupported = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &message2,
        .udp,
        1_400_000,
    );
    defer unsupported.deinit(allocator);
    try expectStatus(unsupported, 415);
    try std.testing.expectEqual(@as(usize, 2), probe.calls);
}

test "SIP contact parsing keeps URI parameters and reads expires" {
    const bare = try parseContactValue(
        "sip:alice@client.example.com:5060;transport=tcp;expires=120",
    );
    try std.testing.expectEqualStrings(
        "sip:alice@client.example.com:5060;transport=tcp",
        bare.uri,
    );
    try std.testing.expectEqual(@as(?u32, 120), bare.expires_seconds);

    const angled = try parseContactValue(
        "\"Alice <Team>\" <sip:alice@example.com>;expires=60;q=0.5",
    );
    try std.testing.expectEqualStrings("sip:alice@example.com", angled.uri);
    try std.testing.expectEqual(@as(?u32, 60), angled.expires_seconds);
    try std.testing.expectError(
        error.InvalidHeaderValue,
        parseContactValue("<sip:alice@example.com"),
    );
    try std.testing.expectError(
        error.InvalidHeaderValue,
        parseContactValue("<sip:alice@example.com>;expires=bad"),
    );
}

test "SIP endpoint marks expired nonces as stale" {
    const allocator = std.testing.allocator;
    const credentials = [_]Credential{.{
        .username = "alice",
        .password = "secret",
    }};
    var endpoint = try SipEndpoint.init(
        allocator,
        .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &credentials,
            .nonce_ttl_us = 1_000_000,
        },
        @splat(0x77),
    );
    defer endpoint.deinit();

    var initial = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKstale1",
        .cseq = 1,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
        },
    });
    defer initial.deinit(allocator);
    var challenge = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &initial,
        .udp,
        10_000,
    );
    defer challenge.deinit(allocator);
    try expectStatus(challenge, 401);
    const auth = try authorizationFromResponse(
        allocator,
        &challenge,
        "alice",
        "secret",
        "REGISTER",
        "sip:example.com",
        "stale-cnonce",
        1,
    );
    defer allocator.free(auth);
    var retry = try testRequest(allocator, .{
        .method = "REGISTER",
        .branch = "z9hG4bKstale2",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{
                .name = "Contact",
                .value = "<sip:alice@client.example.com>",
            },
            .{ .name = "Authorization", .value = auth },
        },
    });
    defer retry.deinit(allocator);
    var expired = try dispatchSingleResponse(
        allocator,
        &endpoint,
        &retry,
        .udp,
        11_100_000,
    );
    defer expired.deinit(allocator);
    try expectStatus(expired, 401);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            expired.header("WWW-Authenticate").?,
            "stale=true",
        ) != null,
    );
}
