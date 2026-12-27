const std = @import("std");
const RtmpError = @import("errors.zig").RtmpError;

pub const version: u8 = 3;
pub const c0_c1_len: usize = 1 + 1536;
pub const c2_len: usize = 1536;
pub const max_input_len: usize = c0_c1_len + c2_len;

pub const State = enum(u8) {
    awaiting_c0_c1,
    awaiting_c2,
    completed,
    failed,
};

pub const FeedResult = struct {
    consumed: usize,
    response_ready: bool,
    completed: bool,
};

/// Server-side classic RTMP handshake (C0/C1/C2 -> S0/S1/S2).
///
/// This is deliberately sans-I/O: it consumes bytes and returns response bytes;
/// it never touches a socket, event loop or clock.
pub const ServerHandshake = struct {
    allocator: std.mem.Allocator,
    random: std.Random,
    server_time_ns: u64,
    state: State = .awaiting_c0_c1,
    input: [max_input_len]u8 = undefined,
    input_len: usize = 0,
    peer_time_seconds: u32 = 0,
    client_c1: [1536]u8 = @splat(0),
    client_challenge: [1528]u8 = @splat(0),

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        server_time_ns: u64,
    ) ServerHandshake {
        return .{
            .allocator = allocator,
            .random = random,
            .server_time_ns = server_time_ns,
        };
    }

    pub fn deinit(self: *ServerHandshake) void {
        self.* = undefined;
    }

    pub fn bytesExpected(self: *const ServerHandshake) usize {
        return switch (self.state) {
            .awaiting_c0_c1 => c0_c1_len - self.input_len,
            .awaiting_c2 => c0_c1_len + c2_len - self.input_len,
            .completed, .failed => 0,
        };
    }

    pub fn feed(
        self: *ServerHandshake,
        input: []const u8,
        output: *std.ArrayListUnmanaged(u8),
    ) (RtmpError || std.mem.Allocator.Error)!FeedResult {
        if (self.state == .completed or self.state == .failed) return error.InvalidState;
        if (input.len == 0) return error.Incomplete;

        var consumed: usize = 0;
        var response_ready = false;
        while (consumed < input.len) {
            const remaining_capacity = max_input_len - self.input_len;
            const copy_len = @min(input.len - consumed, remaining_capacity);
            const old_len = self.input_len;
            @memcpy(self.input[old_len..][0..copy_len], input[consumed..][0..copy_len]);
            self.input_len = old_len + copy_len;
            consumed += copy_len;

            switch (self.state) {
                .awaiting_c0_c1 => {
                    if (self.input_len < c0_c1_len) break;
                    if (self.input[0] != version) {
                        self.state = .failed;
                        return error.UnsupportedVersion;
                    }
                    self.peer_time_seconds = std.mem.readInt(u32, self.input[1..5], .big);
                    @memcpy(self.client_c1[0..], self.input[1..c0_c1_len]);
                    try self.emitServerResponse(output);
                    response_ready = true;
                    self.state = .awaiting_c2;
                    const unconsumed = self.input_len - c0_c1_len;
                    if (unconsumed > 0) {
                        std.mem.copyForwards(
                            u8,
                            self.input[0..unconsumed],
                            self.input[c0_c1_len..self.input_len],
                        );
                        self.input_len = unconsumed;
                    } else {
                        self.input_len = 0;
                    }
                },
                .awaiting_c2 => {
                    if (self.input_len < c2_len) break;
                    // C2 must echo C1. The original C1 is retained from emission.
                    if (!std.mem.eql(u8, self.input[0..c2_len], self.client_c1[0..])) {
                        self.state = .failed;
                        return error.ProtocolViolation;
                    }
                    std.mem.copyForwards(
                        u8,
                        self.input[0 .. self.input_len - c2_len],
                        self.input[c2_len..self.input_len],
                    );
                    self.input_len -= c2_len;
                    self.state = .completed;
                    break;
                },
                .completed, .failed => unreachable,
            }
        }

        return .{
            .consumed = consumed,
            .response_ready = response_ready,
            .completed = self.state == .completed,
        };
    }

    fn emitServerResponse(
        self: *ServerHandshake,
        output: *std.ArrayListUnmanaged(u8),
    ) std.mem.Allocator.Error!void {
        output.clearRetainingCapacity();
        try output.append(self.allocator, version);

        // S1: server time, peer time, random challenge.
        try appendU32(
            self.allocator,
            output,
            @intCast(@min(
                std.math.maxInt(u32),
                self.server_time_ns / std.time.ns_per_s,
            )),
        );
        try appendU32(self.allocator, output, self.peer_time_seconds);
        self.random.bytes(self.client_challenge[0..]);
        try output.appendSlice(self.allocator, &self.client_challenge);

        // S2: echo the received C1 unchanged.
        try output.appendSlice(self.allocator, &self.client_c1);
    }

    fn appendU32(
        allocator: std.mem.Allocator,
        output: *std.ArrayListUnmanaged(u8),
        value: u32,
    ) std.mem.Allocator.Error!void {
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &bytes, value, .big);
        try output.appendSlice(allocator, &bytes);
    }
};

test "server handshake emits deterministic S0/S1/S2 and validates C2" {
    const allocator = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x52544d50);
    var handshake = ServerHandshake.init(allocator, prng.random(), 1 * std.time.ns_per_s);
    defer handshake.deinit();

    var c1: [1536]u8 = @splat(0);
    std.mem.writeInt(u32, c1[0..4], 123, .big);
    std.mem.writeInt(u32, c1[4..8], 0, .big);
    std.Random.bytes(prng.random(), c1[8..]);
    var input: [c0_c1_len]u8 = undefined;
    input[0] = 3;
    @memcpy(input[1..], &c1);

    var output: std.ArrayListUnmanaged(u8) = .empty;
    defer output.deinit(allocator);
    const first = try handshake.feed(&input, &output);
    try std.testing.expect(first.response_ready);
    try std.testing.expectEqual(@as(usize, c0_c1_len), first.consumed);
    try std.testing.expectEqual(@as(usize, 3073), output.items.len);
    try std.testing.expectEqual(@as(u8, 3), output.items[0]);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, output.items[1..5], .big));
    try std.testing.expectEqual(@as(u32, 123), std.mem.readInt(u32, output.items[5..9], .big));
    try std.testing.expectEqualSlices(u8, &c1, output.items[1537..3073]);

    var output2: std.ArrayListUnmanaged(u8) = .empty;
    defer output2.deinit(allocator);
    const second = try handshake.feed(&c1, &output2);
    try std.testing.expect(second.completed);
    try std.testing.expect(!second.response_ready);
    try std.testing.expectEqual(@as(usize, c2_len), second.consumed);
    try std.testing.expectEqual(State.completed, handshake.state);
}

test "server handshake rejects unknown versions and bad C2" {
    const allocator = std.testing.allocator;
    var bad_version: [c0_c1_len]u8 = @splat(0);
    bad_version[0] = 6;
    var prng = std.Random.DefaultPrng.init(1);
    var handshake = ServerHandshake.init(allocator, prng.random(), 0);
    defer handshake.deinit();
    var output: std.ArrayListUnmanaged(u8) = .empty;
    defer output.deinit(allocator);
    try std.testing.expectError(error.UnsupportedVersion, handshake.feed(&bad_version, &output));

    var valid = ServerHandshake.init(allocator, prng.random(), 0);
    defer valid.deinit();
    var c1: [1536]u8 = @splat(7);
    var request: [c0_c1_len]u8 = undefined;
    request[0] = 3;
    @memcpy(request[1..], &c1);
    _ = try valid.feed(&request, &output);
    var wrong_c2: [c2_len]u8 = @splat(8);
    try std.testing.expectError(error.ProtocolViolation, valid.feed(&wrong_c2, &output));
}
