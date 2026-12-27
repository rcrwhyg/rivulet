const std = @import("std");
const errors = @import("errors.zig");
const message = @import("message.zig");

pub const SipError = errors.SipError;
pub const default_t1_us: u64 = 500_000;
pub const default_t2_us: u64 = 4_000_000;
pub const default_t4_us: u64 = 5_000_000;
pub const invite_completed_min_us: u64 = 32_000_000;
pub const max_branch_bytes = 128;
pub const max_method_bytes = 32;

pub const TimerConfig = struct {
    t1_us: u64 = default_t1_us,
    t2_us: u64 = default_t2_us,
    t4_us: u64 = default_t4_us,
    reliable: bool = false,

    pub fn validate(self: TimerConfig) SipError!void {
        if (self.t1_us == 0 or self.t2_us < self.t1_us or self.t4_us == 0) {
            return error.InvalidTimer;
        }
        _ = try totalTimeout(self);
    }
};

pub const ClientState = enum {
    calling,
    trying,
    proceeding,
    completed,
    terminated,
};

pub const ClientAction = enum {
    none,
    retransmit_request,
    timeout,
    deliver_provisional,
    deliver_final,
    acknowledge_and_deliver_final,
    retransmit_ack,
};

pub const ServerState = enum {
    trying,
    proceeding,
    completed,
    confirmed,
    terminated,
};

pub const ServerAction = enum {
    none,
    send_response,
    retransmit_last_response,
    timeout,
};

const StoredKey = struct {
    branch: [max_branch_bytes]u8 = undefined,
    branch_len: u8 = 0,
    method: [max_method_bytes]u8 = undefined,
    method_len: u8 = 0,
    cseq_sequence: u32 = 0,

    fn fromRequest(request: *const message.Request) SipError!StoredKey {
        const cseq = try request.cseq();
        if (!std.mem.eql(u8, cseq.method, request.method)) return error.InvalidCSeq;
        const branch = try request.viaBranch();
        if (branch.len > max_branch_bytes) return error.InvalidVia;
        if (request.method.len > max_method_bytes) return error.InvalidCSeq;
        var key: StoredKey = .{ .cseq_sequence = cseq.sequence };
        key.branch_len = @intCast(branch.len);
        @memcpy(key.branch[0..branch.len], branch);
        key.method_len = @intCast(request.method.len);
        @memcpy(key.method[0..request.method.len], request.method);
        return key;
    }

    fn branchSlice(self: *const StoredKey) []const u8 {
        return self.branch[0..self.branch_len];
    }

    fn methodSlice(self: *const StoredKey) []const u8 {
        return self.method[0..self.method_len];
    }

    fn matchesResponse(self: *const StoredKey, response: *const message.Response) SipError!bool {
        const branch = try response.viaBranch();
        const cseq = try response.cseq();
        return std.mem.eql(u8, branch, self.branchSlice()) and
            cseq.sequence == self.cseq_sequence and
            std.mem.eql(u8, cseq.method, self.methodSlice());
    }

    fn matchesRequest(self: *const StoredKey, request: *const message.Request) SipError!bool {
        const branch = try request.viaBranch();
        const cseq = try request.cseq();
        return std.mem.eql(u8, branch, self.branchSlice()) and
            cseq.sequence == self.cseq_sequence and
            std.mem.eql(u8, cseq.method, self.methodSlice());
    }
};

pub const ClientTransaction = struct {
    key: StoredKey,
    invite: bool,
    config: TimerConfig,
    state: ClientState,
    retransmit_deadline_us: ?u64 = null,
    retransmit_interval_us: u64 = 0,
    timeout_deadline_us: ?u64 = null,
    cleanup_deadline_us: ?u64 = null,

    /// Creates a client transaction and starts Timer A/E and Timer B/F at
    /// `now_us`. ACK requests do not create client transactions.
    pub fn start(
        request: *const message.Request,
        config: TimerConfig,
        now_us: u64,
    ) SipError!ClientTransaction {
        try config.validate();
        if (std.mem.eql(u8, request.method, "ACK")) {
            return error.InvalidTransactionState;
        }
        const key = try StoredKey.fromRequest(request);
        const invite = std.mem.eql(u8, request.method, "INVITE");
        const timeout = try addTimer(now_us, try totalTimeout(config));
        var transaction: ClientTransaction = .{
            .key = key,
            .invite = invite,
            .config = config,
            .state = if (invite) .calling else .trying,
            .timeout_deadline_us = timeout,
        };
        if (!config.reliable) {
            transaction.retransmit_deadline_us =
                try addTimer(now_us, config.t1_us);
            transaction.retransmit_interval_us = config.t1_us;
        }
        return transaction;
    }

    pub fn matchesResponse(
        self: *const ClientTransaction,
        response: *const message.Response,
    ) SipError!bool {
        return self.key.matchesResponse(response);
    }

    pub fn handleResponse(
        self: *ClientTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ClientAction {
        if (!try self.matchesResponse(response)) return error.TransactionMismatch;
        if (self.state == .terminated) return error.InvalidTransactionState;
        if (self.invite) {
            return self.handleInviteResponse(response, now_us);
        }
        return self.handleNonInviteResponse(response, now_us);
    }

    pub fn poll(self: *ClientTransaction, now_us: u64) SipError!ClientAction {
        if (self.state == .terminated) return .none;
        if (self.invite) {
            return self.pollInvite(now_us);
        }
        return self.pollNonInvite(now_us);
    }

    fn handleInviteResponse(
        self: *ClientTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ClientAction {
        if (self.state == .completed) {
            if (response.status >= 300 and response.status <= 699) {
                return .retransmit_ack;
            }
            return .none;
        }
        if (self.state != .calling and self.state != .proceeding) {
            return error.InvalidTransactionState;
        }
        if (response.status >= 100 and response.status <= 199) {
            self.state = .proceeding;
            self.retransmit_deadline_us = null;
            return .deliver_provisional;
        }
        if (response.status >= 200 and response.status <= 299) {
            self.state = .terminated;
            self.clearTimers();
            return .deliver_final;
        }
        if (response.status >= 300 and response.status <= 699) {
            self.state = .completed;
            self.retransmit_deadline_us = null;
            self.timeout_deadline_us = null;
            const linger = try inviteCompletedLinger(self.config);
            self.cleanup_deadline_us = if (self.config.reliable)
                0
            else
                try addTimer(now_us, linger);
            return .acknowledge_and_deliver_final;
        }
        return error.TransactionMismatch;
    }

    fn handleNonInviteResponse(
        self: *ClientTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ClientAction {
        if (self.state == .completed) {
            if (response.status >= 200 and response.status <= 699) return .none;
            return error.TransactionMismatch;
        }
        if (self.state != .trying and self.state != .proceeding) {
            return error.InvalidTransactionState;
        }
        if (response.status >= 100 and response.status <= 199) {
            self.state = .proceeding;
            return .deliver_provisional;
        }
        if (response.status >= 200 and response.status <= 699) {
            self.retransmit_deadline_us = null;
            self.timeout_deadline_us = null;
            if (self.config.reliable) {
                self.state = .terminated;
            } else {
                self.state = .completed;
                self.cleanup_deadline_us =
                    try addTimer(now_us, self.config.t4_us);
            }
            return .deliver_final;
        }
        return error.TransactionMismatch;
    }

    fn pollInvite(self: *ClientTransaction, now_us: u64) SipError!ClientAction {
        switch (self.state) {
            .calling => {
                if (self.timeout_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                        return .timeout;
                    }
                }
                if (self.retransmit_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        const doubled = std.math.mul(
                            u64,
                            self.retransmit_interval_us,
                            2,
                        ) catch return error.InvalidTimer;
                        self.retransmit_interval_us =
                            @min(doubled, try totalTimeout(self.config));
                        self.retransmit_deadline_us =
                            try addTimer(now_us, self.retransmit_interval_us);
                        return .retransmit_request;
                    }
                }
            },
            .proceeding => {
                if (self.timeout_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                        return .timeout;
                    }
                }
            },
            .completed => {
                if (self.cleanup_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                    }
                }
            },
            .terminated => return .none,
            .trying => return error.InvalidTransactionState,
        }
        return .none;
    }

    fn pollNonInvite(self: *ClientTransaction, now_us: u64) SipError!ClientAction {
        switch (self.state) {
            .trying, .proceeding => {
                if (self.timeout_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                        return .timeout;
                    }
                }
                if (self.retransmit_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        if (self.state == .trying) {
                            const doubled = std.math.mul(
                                u64,
                                self.retransmit_interval_us,
                                2,
                            ) catch return error.InvalidTimer;
                            self.retransmit_interval_us =
                                @min(doubled, self.config.t2_us);
                        } else {
                            self.retransmit_interval_us = self.config.t2_us;
                        }
                        self.retransmit_deadline_us =
                            try addTimer(now_us, self.retransmit_interval_us);
                        return .retransmit_request;
                    }
                }
            },
            .completed => {
                if (self.cleanup_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                    }
                }
            },
            .terminated => return .none,
            .calling => return error.InvalidTransactionState,
        }
        return .none;
    }

    fn clearTimers(self: *ClientTransaction) void {
        self.retransmit_deadline_us = null;
        self.timeout_deadline_us = null;
        self.cleanup_deadline_us = null;
    }
};

pub const ServerTransaction = struct {
    key: StoredKey,
    invite: bool,
    config: TimerConfig,
    state: ServerState,
    last_response_status: ?u16 = null,
    retransmit_deadline_us: ?u64 = null,
    retransmit_interval_us: u64 = 0,
    timeout_deadline_us: ?u64 = null,
    linger_deadline_us: ?u64 = null,

    /// Creates a server transaction for a non-ACK request. ACK is absorbed by
    /// an existing INVITE server transaction through `handleAck`.
    pub fn init(
        request: *const message.Request,
        config: TimerConfig,
    ) SipError!ServerTransaction {
        try config.validate();
        if (std.mem.eql(u8, request.method, "ACK")) {
            return error.InvalidTransactionState;
        }
        const invite = std.mem.eql(u8, request.method, "INVITE");
        return .{
            .key = try StoredKey.fromRequest(request),
            .invite = invite,
            .config = config,
            .state = if (invite) .proceeding else .trying,
        };
    }

    pub fn matchesRequest(
        self: *const ServerTransaction,
        request: *const message.Request,
    ) SipError!bool {
        return self.key.matchesRequest(request);
    }

    pub fn handleRequest(
        self: *ServerTransaction,
        request: *const message.Request,
        now_us: u64,
    ) SipError!ServerAction {
        _ = now_us;
        if (!try self.matchesRequest(request)) return error.TransactionMismatch;
        if (self.state == .terminated) return error.InvalidTransactionState;
        if (self.invite) {
            switch (self.state) {
                .proceeding => {
                    if (self.last_response_status) |status| {
                        if (status >= 100 and status <= 199) {
                            return .retransmit_last_response;
                        }
                    }
                    return .none;
                },
                .completed => return .retransmit_last_response,
                .confirmed => return .none,
                else => return error.InvalidTransactionState,
            }
        }
        switch (self.state) {
            .trying => return .none,
            .proceeding => {
                if (self.last_response_status != null and
                    self.last_response_status.? >= 100 and
                    self.last_response_status.? <= 199)
                {
                    return .retransmit_last_response;
                }
                return .none;
            },
            .completed => return .retransmit_last_response,
            .terminated, .confirmed => return error.InvalidTransactionState,
        }
    }

    pub fn sendResponse(
        self: *ServerTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ServerAction {
        if (!try self.key.matchesResponse(response)) {
            return error.TransactionMismatch;
        }
        if (self.state == .terminated) return error.InvalidTransactionState;
        if (self.invite) {
            return self.sendInviteResponse(response, now_us);
        }
        return self.sendNonInviteResponse(response, now_us);
    }

    pub fn handleAck(
        self: *ServerTransaction,
        ack: *const message.Request,
        now_us: u64,
    ) SipError!ServerAction {
        if (!self.invite) return error.InvalidTransactionState;
        if (self.state != .completed and self.state != .confirmed) {
            return error.InvalidTransactionState;
        }
        if (!std.mem.eql(u8, ack.method, "ACK")) {
            return error.TransactionMismatch;
        }
        const cseq = try ack.cseq();
        const branch = try ack.viaBranch();
        if (cseq.sequence != self.key.cseq_sequence or
            !std.mem.eql(u8, cseq.method, "ACK") or
            !std.mem.eql(u8, branch, self.key.branchSlice()))
        {
            return error.TransactionMismatch;
        }
        if (self.state == .confirmed) return .none;
        self.state = .confirmed;
        self.retransmit_deadline_us = null;
        self.timeout_deadline_us = null;
        if (self.config.reliable) {
            self.state = .terminated;
        } else {
            self.linger_deadline_us = try addTimer(now_us, self.config.t4_us);
        }
        return .none;
    }

    pub fn poll(self: *ServerTransaction, now_us: u64) SipError!ServerAction {
        if (self.state == .terminated) return .none;
        if (self.invite) {
            return self.pollInvite(now_us);
        }
        return self.pollNonInvite(now_us);
    }

    fn sendInviteResponse(
        self: *ServerTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ServerAction {
        if (self.state != .proceeding) return .none;
        if (response.status >= 100 and response.status <= 199) {
            self.last_response_status = response.status;
            return .send_response;
        }
        if (response.status >= 200 and response.status <= 299) {
            self.last_response_status = response.status;
            self.state = .terminated;
            self.clearTimers();
            return .send_response;
        }
        if (response.status >= 300 and response.status <= 699) {
            self.last_response_status = response.status;
            self.state = .completed;
            self.timeout_deadline_us =
                try addTimer(now_us, try totalTimeout(self.config));
            if (!self.config.reliable) {
                self.retransmit_interval_us = self.config.t1_us;
                self.retransmit_deadline_us =
                    try addTimer(now_us, self.config.t1_us);
            }
            return .send_response;
        }
        return error.TransactionMismatch;
    }

    fn sendNonInviteResponse(
        self: *ServerTransaction,
        response: *const message.Response,
        now_us: u64,
    ) SipError!ServerAction {
        if (self.state == .completed) return .none;
        if (self.state != .trying and self.state != .proceeding) {
            return error.InvalidTransactionState;
        }
        if (response.status >= 100 and response.status <= 199) {
            self.last_response_status = response.status;
            self.state = .proceeding;
            return .send_response;
        }
        if (response.status >= 200 and response.status <= 699) {
            self.last_response_status = response.status;
            if (self.config.reliable) {
                self.state = .terminated;
            } else {
                self.state = .completed;
                self.timeout_deadline_us =
                    try addTimer(now_us, try totalTimeout(self.config));
            }
            return .send_response;
        }
        return error.TransactionMismatch;
    }

    fn pollInvite(self: *ServerTransaction, now_us: u64) SipError!ServerAction {
        switch (self.state) {
            .completed => {
                if (self.timeout_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                        return .timeout;
                    }
                }
                if (self.retransmit_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        const doubled = std.math.mul(
                            u64,
                            self.retransmit_interval_us,
                            2,
                        ) catch return error.InvalidTimer;
                        self.retransmit_interval_us =
                            @min(doubled, self.config.t2_us);
                        self.retransmit_deadline_us =
                            try addTimer(now_us, self.retransmit_interval_us);
                        return .retransmit_last_response;
                    }
                }
            },
            .confirmed => {
                if (self.linger_deadline_us) |deadline| {
                    if (now_us >= deadline) {
                        self.state = .terminated;
                        self.clearTimers();
                    }
                }
            },
            .proceeding => return .none,
            .terminated => return .none,
            .trying => return error.InvalidTransactionState,
        }
        return .none;
    }

    fn pollNonInvite(self: *ServerTransaction, now_us: u64) SipError!ServerAction {
        if (self.state == .completed) {
            if (self.timeout_deadline_us) |deadline| {
                if (now_us >= deadline) {
                    self.state = .terminated;
                    self.clearTimers();
                }
            }
        }
        return .none;
    }

    fn clearTimers(self: *ServerTransaction) void {
        self.retransmit_deadline_us = null;
        self.timeout_deadline_us = null;
        self.linger_deadline_us = null;
    }
};

fn totalTimeout(config: TimerConfig) SipError!u64 {
    return std.math.mul(u64, config.t1_us, 64) catch error.InvalidTimer;
}

fn inviteCompletedLinger(config: TimerConfig) SipError!u64 {
    if (config.reliable) return 0;
    return @max(invite_completed_min_us, try totalTimeout(config));
}

fn addTimer(now_us: u64, duration_us: u64) SipError!u64 {
    return std.math.add(u64, now_us, duration_us) catch error.InvalidTimer;
}

const RequestFixture = struct {
    wire: []u8,
    request: message.Request,

    fn deinit(self: *RequestFixture, allocator: std.mem.Allocator) void {
        self.request.deinit(allocator);
        allocator.free(self.wire);
        self.* = undefined;
    }
};

const ResponseFixture = struct {
    wire: []u8,
    response: message.Response,

    fn deinit(self: *ResponseFixture, allocator: std.mem.Allocator) void {
        self.response.deinit(allocator);
        allocator.free(self.wire);
        self.* = undefined;
    }
};

fn parseRequestFixture(
    allocator: std.mem.Allocator,
    request_method: []const u8,
    cseq_method: []const u8,
    sequence: u32,
    branch: []const u8,
) !RequestFixture {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/UDP host;branch={s}",
        .{branch},
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} {s}",
        .{ sequence, cseq_method },
    );
    const wire = try message.renderRequest(allocator, .{
        .method = request_method,
        .request_uri = "sip:registrar.example.com",
        .headers = &.{
            .{ .name = "Via", .value = via },
            .{ .name = "Max-Forwards", .value = "70" },
            .{ .name = "To", .value = "<sip:alice@example.com>" },
            .{ .name = "From", .value = "<sip:alice@example.com>;tag=1" },
            .{ .name = "Call-ID", .value = "call-1@host" },
            .{ .name = "CSeq", .value = cseq },
        },
    });
    errdefer allocator.free(wire);
    const parsed = try message.parseRequest(allocator, wire, .{});
    return .{ .wire = wire, .request = parsed };
}

fn parseResponseFixture(
    allocator: std.mem.Allocator,
    status: u16,
    cseq_method: []const u8,
    sequence: u32,
    branch: []const u8,
) !ResponseFixture {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/UDP host;branch={s}",
        .{branch},
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} {s}",
        .{ sequence, cseq_method },
    );
    const wire = try message.renderResponse(allocator, .{
        .status = status,
        .reason = message.reasonPhrase(status),
        .headers = &.{
            .{ .name = "Via", .value = via },
            .{ .name = "To", .value = "<sip:alice@example.com>;tag=9981" },
            .{ .name = "From", .value = "<sip:alice@example.com>;tag=1" },
            .{ .name = "Call-ID", .value = "call-1@host" },
            .{ .name = "CSeq", .value = cseq },
        },
    });
    errdefer allocator.free(wire);
    const parsed = try message.parseResponse(allocator, wire, .{});
    return .{ .wire = wire, .response = parsed };
}

test "INVITE client transaction retransmits, stops on 1xx and ACKs non-2xx" {
    const allocator = std.testing.allocator;
    var invite = try parseRequestFixture(
        allocator,
        "INVITE",
        "INVITE",
        10,
        "z9hG4bKclient1",
    );
    defer invite.deinit(allocator);
    var tx = try ClientTransaction.start(&invite.request, .{}, 0);
    try std.testing.expectEqual(ClientState.calling, tx.state);
    try std.testing.expectEqual(ClientAction.none, try tx.poll(499_999));
    try std.testing.expectEqual(
        ClientAction.retransmit_request,
        try tx.poll(500_000),
    );
    try std.testing.expectEqual(@as(u64, 1_500_000), tx.retransmit_deadline_us.?);

    var trying = try parseResponseFixture(
        allocator,
        100,
        "INVITE",
        10,
        "z9hG4bKclient1",
    );
    defer trying.deinit(allocator);
    try std.testing.expectEqual(
        ClientAction.deliver_provisional,
        try tx.handleResponse(&trying.response, 1_600_000),
    );
    try std.testing.expectEqual(ClientState.proceeding, tx.state);
    try std.testing.expectEqual(ClientAction.none, try tx.poll(5_000_000));

    var busy = try parseResponseFixture(
        allocator,
        486,
        "INVITE",
        10,
        "z9hG4bKclient1",
    );
    defer busy.deinit(allocator);
    try std.testing.expectEqual(
        ClientAction.acknowledge_and_deliver_final,
        try tx.handleResponse(&busy.response, 2_000_000),
    );
    try std.testing.expectEqual(ClientState.completed, tx.state);
    try std.testing.expectEqual(
        ClientAction.retransmit_ack,
        try tx.handleResponse(&busy.response, 2_100_000),
    );
    try std.testing.expectEqual(ClientAction.none, try tx.poll(5_000_000));
    try std.testing.expectEqual(ClientState.completed, tx.state);
    try std.testing.expectEqual(ClientAction.none, try tx.poll(34_000_000));
    try std.testing.expectEqual(ClientState.terminated, tx.state);
}

test "INVITE client transaction delivers 2xx and times out without ACK" {
    const allocator = std.testing.allocator;
    var invite = try parseRequestFixture(
        allocator,
        "INVITE",
        "INVITE",
        11,
        "z9hG4bKclient2",
    );
    defer invite.deinit(allocator);
    var ok_tx = try ClientTransaction.start(&invite.request, .{}, 0);
    var ok = try parseResponseFixture(
        allocator,
        200,
        "INVITE",
        11,
        "z9hG4bKclient2",
    );
    defer ok.deinit(allocator);
    try std.testing.expectEqual(
        ClientAction.deliver_final,
        try ok_tx.handleResponse(&ok.response, 100),
    );
    try std.testing.expectEqual(ClientState.terminated, ok_tx.state);

    var timeout_tx = try ClientTransaction.start(&invite.request, .{}, 0);
    try std.testing.expectEqual(ClientAction.timeout, try timeout_tx.poll(32_000_000));
    try std.testing.expectEqual(ClientState.terminated, timeout_tx.state);
}

test "non-INVITE client transaction follows Timer E, F and K behavior" {
    const allocator = std.testing.allocator;
    var register = try parseRequestFixture(
        allocator,
        "REGISTER",
        "REGISTER",
        1,
        "z9hG4bKreg1",
    );
    defer register.deinit(allocator);
    var tx = try ClientTransaction.start(&register.request, .{}, 0);
    try std.testing.expectEqual(ClientState.trying, tx.state);
    try std.testing.expectEqual(
        ClientAction.retransmit_request,
        try tx.poll(500_000),
    );
    try std.testing.expectEqual(@as(u64, 1_500_000), tx.retransmit_deadline_us.?);

    var trying = try parseResponseFixture(
        allocator,
        100,
        "REGISTER",
        1,
        "z9hG4bKreg1",
    );
    defer trying.deinit(allocator);
    try std.testing.expectEqual(
        ClientAction.deliver_provisional,
        try tx.handleResponse(&trying.response, 600_000),
    );
    try std.testing.expectEqual(ClientState.proceeding, tx.state);
    try std.testing.expectEqual(
        ClientAction.retransmit_request,
        try tx.poll(1_500_000),
    );
    try std.testing.expectEqual(@as(u64, 4_000_000), tx.retransmit_interval_us);

    var unauthorized = try parseResponseFixture(
        allocator,
        401,
        "REGISTER",
        1,
        "z9hG4bKreg1",
    );
    defer unauthorized.deinit(allocator);
    try std.testing.expectEqual(
        ClientAction.deliver_final,
        try tx.handleResponse(&unauthorized.response, 2_000_000),
    );
    try std.testing.expectEqual(ClientState.completed, tx.state);
    try std.testing.expectEqual(
        ClientAction.none,
        try tx.handleResponse(&unauthorized.response, 2_100_000),
    );
    try std.testing.expectEqual(ClientAction.none, try tx.poll(7_000_000));
    try std.testing.expectEqual(ClientState.terminated, tx.state);

    var timeout_tx = try ClientTransaction.start(&register.request, .{}, 0);
    try std.testing.expectEqual(
        ClientAction.timeout,
        try timeout_tx.poll(32_000_000),
    );
}

test "INVITE server transaction retransmits, absorbs ACK and confirms" {
    const allocator = std.testing.allocator;
    var invite = try parseRequestFixture(
        allocator,
        "INVITE",
        "INVITE",
        20,
        "z9hG4bKserver1",
    );
    defer invite.deinit(allocator);
    const config: TimerConfig = .{
        .t1_us = 100,
        .t2_us = 400,
        .t4_us = 500,
    };
    var tx = try ServerTransaction.init(&invite.request, config);
    try std.testing.expectEqual(
        ServerAction.none,
        try tx.handleRequest(&invite.request, 0),
    );

    var trying = try parseResponseFixture(
        allocator,
        100,
        "INVITE",
        20,
        "z9hG4bKserver1",
    );
    defer trying.deinit(allocator);
    try std.testing.expectEqual(
        ServerAction.send_response,
        try tx.sendResponse(&trying.response, 10),
    );
    try std.testing.expectEqual(
        ServerAction.retransmit_last_response,
        try tx.handleRequest(&invite.request, 20),
    );

    var busy = try parseResponseFixture(
        allocator,
        486,
        "INVITE",
        20,
        "z9hG4bKserver1",
    );
    defer busy.deinit(allocator);
    try std.testing.expectEqual(
        ServerAction.send_response,
        try tx.sendResponse(&busy.response, 30),
    );
    try std.testing.expectEqual(ServerState.completed, tx.state);
    try std.testing.expectEqual(
        ServerAction.retransmit_last_response,
        try tx.handleRequest(&invite.request, 40),
    );
    try std.testing.expectEqual(
        ServerAction.retransmit_last_response,
        try tx.poll(130),
    );

    var ack = try parseRequestFixture(
        allocator,
        "ACK",
        "ACK",
        20,
        "z9hG4bKserver1",
    );
    defer ack.deinit(allocator);
    try std.testing.expectEqual(
        ServerAction.none,
        try tx.handleAck(&ack.request, 1_000),
    );
    try std.testing.expectEqual(ServerState.confirmed, tx.state);
    try std.testing.expectEqual(
        ServerAction.none,
        try tx.handleAck(&ack.request, 1_100),
    );
    try std.testing.expectEqual(ServerAction.none, try tx.poll(1_500));
    try std.testing.expectEqual(ServerState.terminated, tx.state);
}

test "non-INVITE server transaction absorbs retransmissions and cleans up" {
    const allocator = std.testing.allocator;
    var register = try parseRequestFixture(
        allocator,
        "REGISTER",
        "REGISTER",
        9,
        "z9hG4bKserver2",
    );
    defer register.deinit(allocator);
    var tx = try ServerTransaction.init(&register.request, .{});
    try std.testing.expectEqual(
        ServerAction.none,
        try tx.handleRequest(&register.request, 0),
    );
    var ok = try parseResponseFixture(
        allocator,
        200,
        "REGISTER",
        9,
        "z9hG4bKserver2",
    );
    defer ok.deinit(allocator);
    try std.testing.expectEqual(
        ServerAction.send_response,
        try tx.sendResponse(&ok.response, 0),
    );
    try std.testing.expectEqual(ServerState.completed, tx.state);
    try std.testing.expectEqual(
        ServerAction.retransmit_last_response,
        try tx.handleRequest(&register.request, 20),
    );
    try std.testing.expectEqual(
        ServerAction.none,
        try tx.sendResponse(&ok.response, 30),
    );
    try std.testing.expectEqual(ServerAction.none, try tx.poll(32_000_000));
    try std.testing.expectEqual(ServerState.terminated, tx.state);
}

test "transactions reject mismatched branches, CSeq and invalid state" {
    const allocator = std.testing.allocator;
    var invite = try parseRequestFixture(
        allocator,
        "INVITE",
        "INVITE",
        30,
        "z9hG4bKmatch",
    );
    defer invite.deinit(allocator);
    var tx = try ClientTransaction.start(&invite.request, .{}, 0);
    var wrong_branch = try parseResponseFixture(
        allocator,
        100,
        "INVITE",
        30,
        "z9hG4bKother",
    );
    defer wrong_branch.deinit(allocator);
    try std.testing.expectError(
        error.TransactionMismatch,
        tx.handleResponse(&wrong_branch.response, 100),
    );
    var ack = try parseRequestFixture(
        allocator,
        "ACK",
        "ACK",
        30,
        "z9hG4bKack",
    );
    defer ack.deinit(allocator);
    try std.testing.expectError(
        error.InvalidTransactionState,
        ClientTransaction.start(&ack.request, .{}, 0),
    );
}
