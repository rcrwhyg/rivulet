const std = @import("std");
const core = @import("rivulet-core");
const sctp = @import("webrtc_sctp.zig");

/// Bounded, sans-I/O WebRTC Data Channel Establishment Protocol (RFC 8832)
/// message codecs and stream/channel establishment registry. SCTP DATA
/// transmission, user-message fragmentation and adapter lifecycle remain
/// separate layers.
pub const DcepError = core.Error || error{
    ProtocolViolation,
    Truncated,
    PacketTooLarge,
    InvalidLength,
    UnsupportedMessageType,
    UnsupportedChannelType,
};

pub const ppid_webrtc_dcep = sctp.ppid_webrtc_dcep;
pub const message_type_ack: u8 = 0x02;
pub const message_type_open: u8 = 0x03;
pub const open_header_length: usize = 12;
pub const max_message_bytes: usize =
    sctp.max_packet_bytes - sctp.common_header_length - sctp.data_chunk_fixed_length;
pub const maximum_channels_limit: usize = 256;

pub const ChannelType = enum(u8) {
    reliable = 0x00,
    partial_reliable_rexmit = 0x01,
    partial_reliable_timed = 0x02,
    reliable_unordered = 0x80,
    partial_reliable_rexmit_unordered = 0x81,
    partial_reliable_timed_unordered = 0x82,

    pub fn fromByte(value: u8) DcepError!ChannelType {
        return switch (value) {
            0x00 => .reliable,
            0x01 => .partial_reliable_rexmit,
            0x02 => .partial_reliable_timed,
            0x80 => .reliable_unordered,
            0x81 => .partial_reliable_rexmit_unordered,
            0x82 => .partial_reliable_timed_unordered,
            else => error.UnsupportedChannelType,
        };
    }

    pub fn isReliable(self: ChannelType) bool {
        return self == .reliable or self == .reliable_unordered;
    }

    pub fn isUnordered(self: ChannelType) bool {
        return (@backingInt(self) & 0x80) != 0;
    }
};

pub const OpenMessage = struct {
    channel_type: ChannelType,
    priority: u16 = 0,
    reliability_parameter: u32 = 0,
    label: []const u8 = "",
    protocol: []const u8 = "",
};

pub const OpenMessageView = struct {
    channel_type: ChannelType,
    priority: u16,
    reliability_parameter: u32,
    label: []const u8,
    protocol: []const u8,
};

pub const MessageView = union(enum) {
    open: OpenMessageView,
    ack,
};

pub fn encodeOpen(
    allocator: std.mem.Allocator,
    message: OpenMessage,
) DcepError![]u8 {
    if (!std.unicode.utf8ValidateSlice(message.label) or
        !std.unicode.utf8ValidateSlice(message.protocol))
    {
        return error.InvalidArgument;
    }
    if (message.channel_type.isReliable() and message.reliability_parameter != 0) {
        return error.InvalidArgument;
    }
    if (message.label.len > std.math.maxInt(u16) or
        message.protocol.len > std.math.maxInt(u16))
    {
        return error.PacketTooLarge;
    }
    const names_length = std.math.add(
        usize,
        message.label.len,
        message.protocol.len,
    ) catch return error.PacketTooLarge;
    const total_length = std.math.add(
        usize,
        open_header_length,
        names_length,
    ) catch return error.PacketTooLarge;
    if (total_length > max_message_bytes) return error.PacketTooLarge;
    const output = try allocator.alloc(u8, total_length);
    errdefer allocator.free(output);
    output[0] = message_type_open;
    output[1] = @backingInt(message.channel_type);
    std.mem.writeInt(u16, output[2..4], message.priority, .big);
    std.mem.writeInt(u32, output[4..8], message.reliability_parameter, .big);
    std.mem.writeInt(u16, output[8..10], @intCast(message.label.len), .big);
    std.mem.writeInt(u16, output[10..12], @intCast(message.protocol.len), .big);
    @memcpy(output[12 .. 12 + message.label.len], message.label);
    @memcpy(
        output[12 + message.label.len ..][0..message.protocol.len],
        message.protocol,
    );
    return output;
}

pub fn decodeOpen(input: []const u8) DcepError!OpenMessageView {
    if (input.len == 0) return error.Truncated;
    if (input.len > max_message_bytes) return error.PacketTooLarge;
    if (input[0] != message_type_open) return error.UnsupportedMessageType;
    if (input.len < open_header_length) return error.Truncated;
    const channel_type = try ChannelType.fromByte(input[1]);
    const priority = std.mem.readInt(u16, input[2..4], .big);
    const reliability_raw = std.mem.readInt(u32, input[4..8], .big);
    const label_length = std.mem.readInt(u16, input[8..10], .big);
    const protocol_length = std.mem.readInt(u16, input[10..12], .big);
    const expected_length = std.math.add(
        usize,
        open_header_length,
        @as(usize, label_length) + @as(usize, protocol_length),
    ) catch return error.InvalidLength;
    if (expected_length != input.len) return error.InvalidLength;
    const label = input[12 .. 12 + @as(usize, label_length)];
    const protocol = input[12 + @as(usize, label_length) ..];
    if (!std.unicode.utf8ValidateSlice(label) or
        !std.unicode.utf8ValidateSlice(protocol))
    {
        return error.ProtocolViolation;
    }
    return .{
        .channel_type = channel_type,
        .priority = priority,
        // RFC 8832 requires reliable channels to ignore this field.
        .reliability_parameter = if (channel_type.isReliable()) 0 else reliability_raw,
        .label = label,
        .protocol = protocol,
    };
}

pub fn encodeAck(allocator: std.mem.Allocator) DcepError![]u8 {
    const output = try allocator.alloc(u8, 1);
    output[0] = message_type_ack;
    return output;
}

pub fn decodeAck(input: []const u8) DcepError!void {
    if (input.len == 0) return error.Truncated;
    if (input[0] != message_type_ack) return error.UnsupportedMessageType;
    if (input.len != 1) return error.InvalidLength;
}

pub fn decodeMessage(input: []const u8) DcepError!MessageView {
    if (input.len == 0) return error.Truncated;
    return switch (input[0]) {
        message_type_ack => blk: {
            try decodeAck(input);
            break :blk .ack;
        },
        message_type_open => .{ .open = try decodeOpen(input) },
        else => error.UnsupportedMessageType,
    };
}

pub const DtlsRole = enum(u8) {
    client,
    server,
};

pub const ChannelState = enum(u8) {
    opening,
    open,
    closing,
};

pub const Channel = struct {
    stream_id: u16,
    state: ChannelState,
    channel_type: ChannelType,
    priority: u16,
    reliability_parameter: u32,
    label: []u8,
    protocol: []u8,

    pub fn deinit(self: *Channel, allocator: std.mem.Allocator) void {
        allocator.free(self.label);
        allocator.free(self.protocol);
        self.* = undefined;
    }
};

pub const ManagerOptions = struct {
    local_role: DtlsRole,
    maximum_channels: usize = 64,

    pub fn validate(self: *const ManagerOptions) DcepError!void {
        if (self.maximum_channels == 0 or
            self.maximum_channels > maximum_channels_limit)
        {
            return error.InvalidArgument;
        }
    }
};

pub const OpenOutcome = struct {
    stream_id: u16,
    message: []u8,

    pub fn deinit(self: *OpenOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
        self.* = undefined;
    }
};

pub const HandleOutcome = union(enum) {
    acknowledged: struct { stream_id: u16 },
    opened: struct { stream_id: u16, ack_message: []u8 },

    pub fn deinit(self: *HandleOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .opened => |*opened| allocator.free(opened.ack_message),
            else => {},
        }
        self.* = undefined;
    }
};

pub const DcepManager = struct {
    allocator: std.mem.Allocator,
    local_role: DtlsRole,
    maximum_channels: usize,
    next_stream_id: u16,
    channels: std.ArrayListUnmanaged(Channel) = .empty,

    pub fn init(
        allocator: std.mem.Allocator,
        options: ManagerOptions,
    ) DcepError!DcepManager {
        try options.validate();
        return .{
            .allocator = allocator,
            .local_role = options.local_role,
            .maximum_channels = options.maximum_channels,
            .next_stream_id = if (options.local_role == .client) 0 else 1,
        };
    }

    pub fn deinit(self: *DcepManager) void {
        for (self.channels.items) |*entry| entry.deinit(self.allocator);
        self.channels.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn openChannel(
        self: *DcepManager,
        message: OpenMessage,
    ) DcepError!OpenOutcome {
        if (self.channels.items.len >= self.maximum_channels) {
            return error.OutOfCapacity;
        }
        const wire = try encodeOpen(self.allocator, message);
        errdefer self.allocator.free(wire);
        const stream_id = self.allocateStreamId() orelse return error.OutOfCapacity;
        const label = try self.allocator.dupe(u8, message.label);
        errdefer self.allocator.free(label);
        const protocol = try self.allocator.dupe(u8, message.protocol);
        errdefer self.allocator.free(protocol);
        try self.channels.append(self.allocator, .{
            .stream_id = stream_id,
            .state = .opening,
            .channel_type = message.channel_type,
            .priority = message.priority,
            .reliability_parameter = if (message.channel_type.isReliable())
                0
            else
                message.reliability_parameter,
            .label = label,
            .protocol = protocol,
        });
        return .{ .stream_id = stream_id, .message = wire };
    }

    pub fn handleMessage(
        self: *DcepManager,
        stream_id: u16,
        payload: []const u8,
    ) DcepError!HandleOutcome {
        const message = try decodeMessage(payload);
        switch (message) {
            .ack => {
                const existing = self.findChannel(stream_id) orelse
                    return error.ProtocolViolation;
                if (existing.state != .opening) return error.InvalidState;
                existing.state = .open;
                return .{ .acknowledged = .{ .stream_id = stream_id } };
            },
            .open => |open| {
                if (self.findChannel(stream_id) != null) return error.InvalidState;
                if (stream_id == std.math.maxInt(u16) or
                    !self.peerCanOpen(stream_id))
                {
                    return error.ProtocolViolation;
                }
                if (self.channels.items.len >= self.maximum_channels) {
                    return error.OutOfCapacity;
                }
                const ack_message = try encodeAck(self.allocator);
                errdefer self.allocator.free(ack_message);
                const label = try self.allocator.dupe(u8, open.label);
                errdefer self.allocator.free(label);
                const protocol = try self.allocator.dupe(u8, open.protocol);
                errdefer self.allocator.free(protocol);
                try self.channels.append(self.allocator, .{
                    .stream_id = stream_id,
                    .state = .open,
                    .channel_type = open.channel_type,
                    .priority = open.priority,
                    .reliability_parameter = open.reliability_parameter,
                    .label = label,
                    .protocol = protocol,
                });
                return .{ .opened = .{
                    .stream_id = stream_id,
                    .ack_message = ack_message,
                } };
            },
        }
    }

    pub fn channel(self: *const DcepManager, stream_id: u16) ?*const Channel {
        for (self.channels.items) |*entry| {
            if (entry.stream_id == stream_id) return entry;
        }
        return null;
    }

    pub fn channelCount(self: *const DcepManager) usize {
        return self.channels.items.len;
    }

    pub fn channelAt(self: *DcepManager, index: usize) ?*Channel {
        if (index >= self.channels.items.len) return null;
        return &self.channels.items[index];
    }

    pub fn markOpen(self: *DcepManager, stream_id: u16) DcepError!void {
        const existing = self.findChannel(stream_id) orelse
            return error.ProtocolViolation;
        if (existing.state == .opening) existing.state = .open;
    }

    pub fn markClosing(self: *DcepManager, stream_id: u16) DcepError!void {
        const existing = self.findChannel(stream_id) orelse
            return error.ProtocolViolation;
        if (existing.state == .closing) return error.InvalidState;
        existing.state = .closing;
    }

    pub fn reopen(self: *DcepManager, stream_id: u16) DcepError!void {
        const existing = self.findChannel(stream_id) orelse
            return error.ProtocolViolation;
        if (existing.state != .closing) return error.InvalidState;
        existing.state = .open;
    }

    pub fn closeChannel(self: *DcepManager, stream_id: u16) bool {
        for (self.channels.items, 0..) |*entry, index| {
            if (entry.stream_id != stream_id) continue;
            entry.deinit(self.allocator);
            _ = self.channels.orderedRemove(index);
            return true;
        }
        return false;
    }

    fn findChannel(self: *DcepManager, stream_id: u16) ?*Channel {
        for (self.channels.items) |*entry| {
            if (entry.stream_id == stream_id) return entry;
        }
        return null;
    }

    fn peerCanOpen(self: *const DcepManager, stream_id: u16) bool {
        const peer_uses_even = self.local_role == .server;
        return if (peer_uses_even)
            (stream_id & 1) == 0
        else
            (stream_id & 1) == 1;
    }

    fn allocateStreamId(self: *DcepManager) ?u16 {
        const local_uses_even = self.local_role == .client;
        const start: u16 = if (local_uses_even) 0 else 1;
        var candidate = self.next_stream_id;
        var attempts: usize = 0;
        while (attempts < 32_768) : (attempts += 1) {
            if (candidate == std.math.maxInt(u16)) {
                candidate = start;
                continue;
            }
            if (self.findChannel(candidate) == null) {
                var next = candidate +% 2;
                if (next == std.math.maxInt(u16)) next = start;
                self.next_stream_id = next;
                return candidate;
            }
            candidate +%= 2;
        }
        return null;
    }
};

test "DCEP OPEN and ACK messages round trip with RFC 8832 channel types" {
    const allocator = std.testing.allocator;
    const message = OpenMessage{
        .channel_type = .reliable_unordered,
        .priority = 128,
        .label = "chat",
        .protocol = "json",
    };
    const wire = try encodeOpen(allocator, message);
    defer allocator.free(wire);
    try std.testing.expectEqual(message_type_open, wire[0]);
    try std.testing.expectEqual(@as(u8, 0x80), wire[1]);
    try std.testing.expectEqual(@as(u16, 128), std.mem.readInt(u16, wire[2..4], .big));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, wire[4..8], .big));
    try std.testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, wire[8..10], .big));
    try std.testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, wire[10..12], .big));
    const decoded = try decodeOpen(wire);
    try std.testing.expectEqual(ChannelType.reliable_unordered, decoded.channel_type);
    try std.testing.expect(decoded.channel_type.isUnordered());
    try std.testing.expect(decoded.channel_type.isReliable());
    try std.testing.expectEqual(@as(u16, 128), decoded.priority);
    try std.testing.expectEqual(@as(u32, 0), decoded.reliability_parameter);
    try std.testing.expectEqualStrings("chat", decoded.label);
    try std.testing.expectEqualStrings("json", decoded.protocol);
    const message_view = try decodeMessage(wire);
    try std.testing.expect(message_view == .open);

    const partial = try encodeOpen(allocator, .{
        .channel_type = .partial_reliable_rexmit,
        .priority = 3,
        .reliability_parameter = 7,
        .label = "bulk",
        .protocol = "",
    });
    defer allocator.free(partial);
    const partial_view = try decodeOpen(partial);
    try std.testing.expectEqual(ChannelType.partial_reliable_rexmit, partial_view.channel_type);
    try std.testing.expectEqual(@as(u32, 7), partial_view.reliability_parameter);
    try std.testing.expect(!partial_view.channel_type.isUnordered());

    const ack = try encodeAck(allocator);
    defer allocator.free(ack);
    try std.testing.expectEqual(@as(u8, 0x02), ack[0]);
    try decodeAck(ack);
    const ack_view = try decodeMessage(ack);
    try std.testing.expect(ack_view == .ack);
}

test "DCEP codecs reject invalid reliability, UTF-8 and lengths" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.InvalidArgument,
        encodeOpen(allocator, .{
            .channel_type = .reliable,
            .reliability_parameter = 1,
            .label = "bad",
        }),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        encodeOpen(allocator, .{
            .channel_type = .reliable,
            .label = &.{0xff},
        }),
    );
    const wire = try encodeOpen(allocator, .{
        .channel_type = .reliable,
        .label = "chat",
    });
    defer allocator.free(wire);
    const invalid_utf8 = try allocator.dupe(u8, wire);
    defer allocator.free(invalid_utf8);
    invalid_utf8[12] = 0xff;
    try std.testing.expectError(error.ProtocolViolation, decodeOpen(invalid_utf8));
    const wrong_length = try allocator.dupe(u8, wire);
    defer allocator.free(wrong_length);
    std.mem.writeInt(u16, wrong_length[8..10], 5, .big);
    try std.testing.expectError(error.InvalidLength, decodeOpen(wrong_length));
    try std.testing.expectError(error.Truncated, decodeOpen(wire[0..8]));
    try std.testing.expectError(
        error.UnsupportedMessageType,
        decodeMessage(&.{0xff}),
    );
    const bad_ack = [_]u8{ message_type_ack, 0 };
    try std.testing.expectError(error.InvalidLength, decodeAck(&bad_ack));
    try std.testing.expectError(
        error.UnsupportedChannelType,
        decodeOpen(&[_]u8{
            message_type_open, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        }),
    );
}

test "DCEP manager establishes even and odd stream channels" {
    const allocator = std.testing.allocator;
    var client = try DcepManager.init(allocator, .{
        .local_role = .client,
        .maximum_channels = 4,
    });
    defer client.deinit();
    var server = try DcepManager.init(allocator, .{
        .local_role = .server,
        .maximum_channels = 4,
    });
    defer server.deinit();

    var client_open = try client.openChannel(.{
        .channel_type = .reliable,
        .priority = 0,
        .label = "chat",
        .protocol = "",
    });
    defer client_open.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0), client_open.stream_id);
    try std.testing.expectEqual(ChannelState.opening, client.channel(0).?.state);

    var server_opened = try server.handleMessage(0, client_open.message);
    defer server_opened.deinit(allocator);
    try std.testing.expect(server_opened == .opened);
    try std.testing.expectEqual(ChannelState.open, server.channel(0).?.state);
    try std.testing.expectEqualStrings("chat", server.channel(0).?.label);
    try std.testing.expectEqual(@as(usize, 1), server.channelCount());

    var client_ack = try client.handleMessage(0, server_opened.opened.ack_message);
    defer client_ack.deinit(allocator);
    try std.testing.expect(client_ack == .acknowledged);
    try std.testing.expectEqual(ChannelState.open, client.channel(0).?.state);

    var server_open = try server.openChannel(.{
        .channel_type = .partial_reliable_rexmit,
        .priority = 5,
        .reliability_parameter = 2,
        .label = "bulk",
        .protocol = "bin",
    });
    defer server_open.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 1), server_open.stream_id);
    var client_opened = try client.handleMessage(1, server_open.message);
    defer client_opened.deinit(allocator);
    try std.testing.expect(client_opened == .opened);
    try std.testing.expectEqualStrings("bulk", client.channel(1).?.label);
    try std.testing.expectEqualStrings("bin", client.channel(1).?.protocol);
    try std.testing.expectEqual(@as(u32, 2), client.channel(1).?.reliability_parameter);
    var server_ack = try server.handleMessage(1, client_opened.opened.ack_message);
    defer server_ack.deinit(allocator);
    try std.testing.expect(server_ack == .acknowledged);

    var next_client_open = try client.openChannel(.{
        .channel_type = .reliable_unordered,
        .label = "next",
    });
    defer next_client_open.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 2), next_client_open.stream_id);
    var next_server_open = try server.openChannel(.{
        .channel_type = .reliable,
        .label = "next",
    });
    defer next_server_open.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 3), next_server_open.stream_id);

    const valid_open = try encodeOpen(allocator, .{
        .channel_type = .reliable,
        .label = "parity",
    });
    defer allocator.free(valid_open);
    try std.testing.expectError(
        error.ProtocolViolation,
        client.handleMessage(4, valid_open),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        server.handleMessage(5, valid_open),
    );
    try std.testing.expectError(
        error.InvalidState,
        server.handleMessage(0, valid_open),
    );
    const ack = try encodeAck(allocator);
    defer allocator.free(ack);
    try std.testing.expectError(
        error.ProtocolViolation,
        client.handleMessage(6, ack),
    );
}

test "DCEP manager enforces bounded channel capacity and channel close" {
    const allocator = std.testing.allocator;
    var manager = try DcepManager.init(allocator, .{
        .local_role = .client,
        .maximum_channels = 1,
    });
    defer manager.deinit();
    var first = try manager.openChannel(.{
        .channel_type = .reliable,
        .label = "first",
    });
    defer first.deinit(allocator);
    try std.testing.expectError(
        error.OutOfCapacity,
        manager.openChannel(.{
            .channel_type = .reliable,
            .label = "second",
        }),
    );
    try std.testing.expect(manager.closeChannel(0));
    try std.testing.expect(!manager.closeChannel(0));
    try std.testing.expectEqual(@as(usize, 0), manager.channelCount());
    var reopened = try manager.openChannel(.{
        .channel_type = .reliable,
        .label = "reopened",
    });
    defer reopened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 2), reopened.stream_id);
}
