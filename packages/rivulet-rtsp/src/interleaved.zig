const std = @import("std");
const rtp = @import("rivulet_rtp");

pub const InterleavedError = error{
    ProtocolViolation,
    Incomplete,
    FrameTooLarge,
    InvalidChannel,
    OutOfMemory,
};

pub const Kind = enum(u8) {
    rtp,
    rtcp,
};

pub const Frame = struct {
    channel: u8,
    payload: []u8,

    pub fn kind(self: *const Frame) Kind {
        return if (self.channel % 2 == 0) .rtp else .rtcp;
    }

    pub fn deinit(self: *Frame, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const ParsedFrame = struct {
    channel: u8,
    payload: []const u8,

    pub fn kind(self: *const ParsedFrame) Kind {
        return if (self.channel % 2 == 0) .rtp else .rtcp;
    }
};

pub fn parseExact(input: []const u8) InterleavedError!ParsedFrame {
    if (input.len < 4) return error.Incomplete;
    if (input[0] != '$') return error.ProtocolViolation;
    const channel = input[1];
    const length = std.mem.readInt(u16, input[2..4], .big);
    if (length == 0) return error.ProtocolViolation;
    if (input.len < 4 + @as(usize, length)) return error.Incomplete;
    if (input.len != 4 + @as(usize, length)) return error.ProtocolViolation;
    return .{ .channel = channel, .payload = input[4..][0..length] };
}

pub fn encode(
    allocator: std.mem.Allocator,
    channel: u8,
    payload: []const u8,
) (InterleavedError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (payload.len == 0 or payload.len > std.math.maxInt(u16)) return error.ProtocolViolation;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeByte('$');
    try writer.writeByte(channel);
    var length: [2]u8 = undefined;
    std.mem.writeInt(u16, &length, @intCast(payload.len), .big);
    try writer.writeAll(&length);
    try writer.writeAll(payload);
    return output.toOwnedSlice();
}

/// Incremental RTSP-over-TCP interleaved framer.
pub const Framer = struct {
    allocator: std.mem.Allocator,
    max_frame_bytes: usize,
    pending: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, max_frame_bytes: usize) Framer {
        std.debug.assert(max_frame_bytes >= 12);
        return .{ .allocator = allocator, .max_frame_bytes = max_frame_bytes };
    }

    pub fn deinit(self: *Framer) void {
        self.pending.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn pendingCount(self: *const Framer) usize {
        return self.pending.items.len;
    }

    pub fn reset(self: *Framer) void {
        self.pending.clearRetainingCapacity();
    }

    /// Buffers arbitrary TCP bytes and appends complete owned frames.
    pub fn feed(
        self: *Framer,
        input: []const u8,
        frames: *std.ArrayListUnmanaged(Frame),
    ) (InterleavedError || std.mem.Allocator.Error)!usize {
        const buffered_before = self.pending.items.len;
        if (buffered_before + input.len > self.max_frame_bytes + 4) return error.FrameTooLarge;
        try self.pending.appendSlice(self.allocator, input);

        while (true) {
            if (self.pending.items.len == 0) break;
            if (self.pending.items[0] != '$') return error.ProtocolViolation;
            if (self.pending.items.len < 4) break;
            const length = std.mem.readInt(u16, self.pending.items[2..4], .big);
            if (length == 0) return error.ProtocolViolation;
            const total = 4 + @as(usize, length);
            if (total > self.max_frame_bytes) return error.FrameTooLarge;
            if (self.pending.items.len < total) break;

            const payload = try self.allocator.dupe(u8, self.pending.items[4..total]);
            errdefer self.allocator.free(payload);
            try frames.append(self.allocator, .{
                .channel = self.pending.items[1],
                .payload = payload,
            });

            const remaining_len = self.pending.items.len - total;
            if (remaining_len != 0) {
                std.mem.copyForwards(
                    u8,
                    self.pending.items[0..remaining_len],
                    self.pending.items[total..],
                );
            }
            self.pending.shrinkRetainingCapacity(remaining_len);
        }

        return buffered_before + input.len - self.pending.items.len;
    }
};

pub const MediaKind = enum(u8) {
    video,
    audio,

    pub fn label(self: MediaKind) []const u8 {
        return @tagName(self);
    }
};

pub const Binding = struct {
    channel: u8,
    media_kind: MediaKind,
    track_id: u16,
    payload_type: u7,
    clock_rate: u32,
    ssrc: ?u32 = null,
};

pub const BoundPacket = struct {
    binding: Binding,
    channel: u8,
    sequence: ?u16,
    timestamp: ?u32,
    payload: []const u8,
    is_rtcp: bool,
};

/// Routes an interleaved channel to a media track and validates RTP metadata.
///
/// Even channels are RTP; odd channels are RTCP. RTCP is intentionally returned
/// as raw compound bytes so callers can select the relevant SR/RR events.
pub const Router = struct {
    allocator: std.mem.Allocator,
    max_bindings: usize = 16,
    bindings: std.ArrayListUnmanaged(Binding) = .empty,

    pub fn init(allocator: std.mem.Allocator) Router {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Router) void {
        self.bindings.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn bind(self: *Router, channel: u8, binding: Binding) InterleavedError!void {
        if (channel % 2 != 0) return error.InvalidChannel;
        if (self.bindings.items.len >= self.max_bindings) return error.OutOfMemory;
        for (self.bindings.items) |existing| {
            if (existing.track_id == binding.track_id or
                existing.channel == channel)
            {
                return error.InvalidChannel;
            }
        }
        try self.bindings.append(self.allocator, binding);
    }

    pub fn bindTransport(
        self: *Router,
        channel: u8,
        media_kind: MediaKind,
        track_id: u16,
        payload_type: u7,
        clock_rate: u32,
    ) InterleavedError!void {
        return self.bind(channel, .{
            .channel = channel,
            .media_kind = media_kind,
            .track_id = track_id,
            .payload_type = payload_type,
            .clock_rate = clock_rate,
        });
    }

    pub fn bindingForChannel(self: *const Router, channel: u8) ?*const Binding {
        const even_channel = channel & 0xfe;
        for (self.bindings.items) |*binding| {
            if (binding.channel == even_channel) return binding;
        }
        return null;
    }

    pub fn route(self: *const Router, frame: ParsedFrame) InterleavedError!BoundPacket {
        const binding = self.bindingForChannel(frame.channel) orelse return error.InvalidChannel;
        if (frame.kind() == .rtcp) {
            return .{
                .binding = binding.*,
                .channel = frame.channel,
                .sequence = null,
                .timestamp = null,
                .payload = frame.payload,
                .is_rtcp = true,
            };
        }
        const packet = rtp.parse(frame.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        if (packet.payload_type != binding.payload_type) return error.ProtocolViolation;
        if (binding.ssrc) |expected| {
            if (packet.ssrc != expected) return error.ProtocolViolation;
        }
        return .{
            .binding = binding.*,
            .channel = frame.channel,
            .sequence = packet.sequence,
            .timestamp = packet.timestamp,
            .payload = packet.payload,
            .is_rtcp = false,
        };
    }
};

test "interleaved framer buffers split frames and returns owned payloads" {
    var framer = Framer.init(std.testing.allocator, 1024);
    defer framer.deinit();
    var frames: std.ArrayListUnmanaged(Frame) = .empty;
    defer {
        for (frames.items) |*frame| frame.deinit(std.testing.allocator);
        frames.deinit(std.testing.allocator);
    }

    var wire: [17]u8 = undefined;
    wire[0] = '$';
    wire[1] = 0;
    std.mem.writeInt(u16, wire[2..4], 4, .big);
    @memcpy(wire[4..8], "RTP!");
    wire[8] = '$';
    wire[9] = 1;
    std.mem.writeInt(u16, wire[10..12], 5, .big);
    @memcpy(wire[12..17], "RTCP!");

    try std.testing.expectEqual(@as(usize, 8), try framer.feed(wire[0..8], &frames));
    try std.testing.expectEqual(@as(usize, 1), frames.items.len);
    try std.testing.expectEqual(@as(usize, 9), try framer.feed(wire[8..], &frames));
    try std.testing.expectEqual(@as(usize, 2), frames.items.len);
    try std.testing.expectEqual(Kind.rtp, frames.items[0].kind());
    try std.testing.expectEqualStrings("RTP!", frames.items[0].payload);
    try std.testing.expectEqual(Kind.rtcp, frames.items[1].kind());
    try std.testing.expectEqualStrings("RTCP!", frames.items[1].payload);
}

test "interleaved router binds channels and validates RTP metadata" {
    var router = Router.init(std.testing.allocator);
    defer router.deinit();
    try router.bindTransport(0, .video, 1, 96, 90_000);
    try router.bindTransport(2, .audio, 2, 97, 48_000);
    try std.testing.expectError(
        error.InvalidChannel,
        router.bindTransport(0, .video, 3, 96, 90_000),
    );

    const wire = try encode(std.testing.allocator, 2, &.{
        0x80, 0x61, 0, 1,
        0,    0,    1, 0,
        0,    0,    0, 1,
        'A',
    });
    defer std.testing.allocator.free(wire);
    const parsed = try parseExact(wire);
    const routed = try router.route(parsed);
    try std.testing.expectEqual(MediaKind.audio, routed.binding.media_kind);
    try std.testing.expectEqual(@as(u16, 2), routed.binding.track_id);
    try std.testing.expectEqual(@as(?u16, 1), routed.sequence);
    try std.testing.expectEqual(@as(u32, 256), routed.timestamp.?);
    try std.testing.expectEqualStrings("A", routed.payload);
}
