const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const rtmp = @import("rivulet_rtmp");
const protocols = @import("rivulet-protocols");
const registry_mod = @import("registry.zig");
const model_mod = @import("model.zig");

pub const CommandState = enum(u8) {
    idle,
    connected,
    ready,
    publishing,
    playing,
    paused,
    closed,

    pub fn label(self: CommandState) []const u8 {
        return @tagName(self);
    }
};

pub const CommandOutcome = enum(u8) {
    command_accepted,
    session_opened,
    session_paused,
    session_closed,
    media_metadata,
    media_published,
    ignored,

    pub fn label(self: CommandOutcome) []const u8 {
        return @tagName(self);
    }
};

pub const SessionResult = struct {
    outcome: CommandOutcome,
    state: CommandState,
    response: []u8,
    registry_session_id: ?core.StableId = null,

    pub fn deinit(self: *SessionResult, allocator: std.mem.Allocator) void {
        allocator.free(self.response);
        self.* = undefined;
    }
};

pub const SessionError = rtmp.command.CommandError || rtmp.command.DecodeError || core.Error || model_mod.PolicyHookError ||
    protocols.bridge.BridgeError || std.mem.Allocator.Error ||
    error{ WriteFailed, InvalidState, UnexpectedCommandArguments };

/// Binds RTMP command transitions to the Rivulet registry and caches codec
/// sequence metadata on track admission.
///
/// This is a sans-I/O adapter: callers feed assembled AMF0 command payloads and
/// assembled audio/video messages. It does not read from a socket.
pub const RtmpRegistrySession = struct {
    allocator: std.mem.Allocator,
    registry: *registry_mod.Registry,
    stream_id: core.StableId,
    state: CommandState = .idle,
    role: ?registry_mod.SessionRole = null,
    registry_session_id: ?core.StableId = null,
    registry_session_open: bool = false,
    stream_name: [256]u8 = @splat(0),
    stream_name_len: u8 = 0,
    media_bridge: ?*protocols.bridge.RtmpProducerBridge = null,
    demuxer: protocols.rtmp_media.Demuxer = .{},
    last_transaction_id: ?i32 = null,

    pub fn init(allocator: std.mem.Allocator, registry: *registry_mod.Registry, stream_id: core.StableId) RtmpRegistrySession {
        return .{
            .allocator = allocator,
            .registry = registry,
            .stream_id = stream_id,
        };
    }

    pub fn deinit(self: *RtmpRegistrySession) void {
        self.registry.closeSession(self.registry_session_id orelse return, logicalNow()) catch {};
        if (self.media_bridge) |bridge| {
            self.allocator.destroy(bridge);
        }
        self.* = undefined;
    }

    pub fn attachProducerBridge(self: *RtmpRegistrySession, bridge: *protocols.bridge.RtmpProducerBridge) void {
        self.media_bridge = bridge;
    }

    pub fn registrySession(self: *const RtmpRegistrySession) ?*const registry_mod.SessionRecord {
        const id = self.registry_session_id orelse return null;
        return self.registry.sessionById(id);
    }

    pub fn streamName(self: *const RtmpRegistrySession) []const u8 {
        return self.stream_name[0..self.stream_name_len];
    }

    pub fn handleCommandPayload(self: *RtmpRegistrySession, payload: []const u8) SessionError!SessionResult {
        var parsed = rtmp.command.decode(self.allocator, payload) catch |err| {
            return try self.errorResult(if (self.last_transaction_id) |id| id else 0, "INVALID_COMMAND", @errorName(err));
        };
        defer parsed.deinit();
        self.last_transaction_id = parsed.command.transactionInteger();
        return self.handleCommand(&parsed.command);
    }

    pub fn handleMediaMessage(self: *RtmpRegistrySession, message: rtmp.chunk.OwnedMessage) SessionError!SessionResult {
        if (self.state != .publishing) return self.errorResult(self.last_transaction_id orelse 0, "NOT_PUBLISHING", "media requires an active publish session");
        switch (message.type_id) {
            rtmp.chunk.MessageTypeId.audio, rtmp.chunk.MessageTypeId.video => {},
            else => {
                const response = try rtmp.command.encodeKnown(self.allocator, .result, self.last_transaction_id orelse 0, &.{.null});
                return .{ .outcome = .ignored, .state = self.state, .response = response, .registry_session_id = self.registry_session_id };
            },
        }

        const event = try self.demuxer.decodeHeader(message);
        const media_kind: media.TrackKind = if (event == .audio) .audio else .video;
        const data_offset: usize = switch (event) {
            .audio => |header| blk: {
                if (header.packet_type == .sequence_header) break :blk header.data_offset;
                break :blk std.math.maxInt(usize);
            },
            .video => |header| blk: {
                if (header.packet_type == .sequence_header) break :blk header.data_offset;
                break :blk std.math.maxInt(usize);
            },
        };
        if (data_offset != std.math.maxInt(usize)) {
            const data = message.payload[data_offset..];
            try self.registry.storeSequenceMetadata(self.stream_id, media_kind, data, logicalNow());
            const response = try rtmp.command.encodeKnown(self.allocator, .result, self.last_transaction_id orelse 0, &.{.null});
            return .{
                .outcome = .media_metadata,
                .state = self.state,
                .response = response,
                .registry_session_id = self.registry_session_id,
            };
        }
        if (self.media_bridge) |bridge| {
            const outcome = try bridge.publishMessage(message);
            const response = try rtmp.command.encodeKnown(self.allocator, .result, self.last_transaction_id orelse 0, &.{.null});
            return .{
                .outcome = if (outcome == .published) .media_published else .media_metadata,
                .state = self.state,
                .response = response,
                .registry_session_id = self.registry_session_id,
            };
        }
        return self.errorResult(self.last_transaction_id orelse 0, "NO_MEDIA_BRIDGE", "producer bridge is not attached");
    }

    fn handleCommand(self: *RtmpRegistrySession, command: *const rtmp.command.Command) SessionError!SessionResult {
        const known = command.known() orelse
            return self.errorResult(command.transactionInteger().?, "UNSUPPORTED_COMMAND", "command is not enabled");
        return switch (known) {
            .connect => self.accept(command, .connected, .command_accepted),
            .create_stream => if (self.state == .connected)
                self.accept(command, .ready, .command_accepted)
            else
                self.errorResult(command.transactionInteger().?, "INVALID_STATE", "connect is required before createStream"),
            .publish => self.open(command, .source, .publishing, .session_opened),
            .play => self.open(command, .consumer, .playing, .session_opened),
            .pause => self.pause(command),
            .close_stream, .delete_stream => self.close(command),
            else => self.errorResult(command.transactionInteger().?, "UNSUPPORTED_COMMAND", "command is not enabled by this adapter"),
        };
    }

    fn accept(self: *RtmpRegistrySession, command: *const rtmp.command.Command, state: CommandState, outcome: CommandOutcome) SessionError!SessionResult {
        const response = try rtmp.command.encodeKnown(self.allocator, .result, command.transactionInteger().?, &.{.null});
        self.state = state;
        return .{ .outcome = outcome, .state = state, .response = response, .registry_session_id = self.registry_session_id };
    }

    fn open(
        self: *RtmpRegistrySession,
        command: *const rtmp.command.Command,
        role: registry_mod.SessionRole,
        state: CommandState,
        outcome: CommandOutcome,
    ) SessionError!SessionResult {
        if (self.state != .connected and self.state != .ready and self.state != .paused) {
            return self.errorResult(command.transactionInteger().?, "INVALID_STATE", "connect is required first");
        }
        if (self.registry_session_open) {
            return self.errorResult(command.transactionInteger().?, "SESSION_EXISTS", "a registry session is already active");
        }
        const stream_name = commandString(command, 1) orelse
            return self.errorResult(command.transactionInteger().?, "INVALID_COMMAND_ARGUMENTS", "stream name is required");
        if (stream_name.len > self.stream_name.len) {
            return self.errorResult(command.transactionInteger().?, "INVALID_COMMAND_ARGUMENTS", "stream name is too long");
        }
        @memcpy(self.stream_name[0..stream_name.len], stream_name);
        self.stream_name_len = @intCast(stream_name.len);

        self.registry.authorizeSession(.{
            .stream_id = self.stream_id,
            .role = role,
            .protocol = .rtmp,
        }, logicalNow()) catch |err| switch (err) {
            error.PolicyDenied => {
                const action = if (role == .source) "PUBLISH_POLICY_DENIED" else "PLAY_POLICY_DENIED";
                return try self.errorResult(command.transactionInteger().?, action, "policy denied this RTMP operation");
            },
            else => return err,
        };
        const session = try self.registry.openSession(.{
            .stream_id = self.stream_id,
            .role = role,
            .protocol = .rtmp,
        }, logicalNow());
        self.registry_session_id = session.id;
        self.registry_session_open = true;
        self.role = role;
        self.state = state;
        try self.registry.setSessionState(session.id, .live, logicalNow());
        const response = try rtmp.command.encodeKnown(self.allocator, .result, command.transactionInteger().?, &.{.null});
        return .{
            .outcome = outcome,
            .state = state,
            .response = response,
            .registry_session_id = session.id,
        };
    }

    fn pause(self: *RtmpRegistrySession, command: *const rtmp.command.Command) SessionError!SessionResult {
        if (self.state != .publishing and self.state != .playing) {
            return self.errorResult(command.transactionInteger().?, "INVALID_STATE", "pause requires publish or play");
        }
        const registry_session = self.registrySession() orelse return error.InvalidState;
        try self.registry.setSessionState(registry_session.id, .ready, logicalNow());
        self.state = .paused;
        const response = try rtmp.command.encodeKnown(self.allocator, .result, command.transactionInteger().?, &.{.null});
        return .{
            .outcome = .session_paused,
            .state = self.state,
            .response = response,
            .registry_session_id = registry_session.id,
        };
    }

    fn close(self: *RtmpRegistrySession, command: *const rtmp.command.Command) SessionError!SessionResult {
        if (!self.registry_session_open) {
            return self.errorResult(command.transactionInteger().?, "SESSION_NOT_FOUND", "no registry session is active");
        }
        const registry_session = self.registrySession() orelse return error.InvalidState;
        const id = registry_session.id;
        try self.registry.closeSession(id, logicalNow());
        self.registry_session_open = false;
        self.registry_session_id = null;
        self.role = null;
        self.state = .connected;
        const response = try rtmp.command.encodeKnown(self.allocator, .result, command.transactionInteger().?, &.{.null});
        return .{
            .outcome = .session_closed,
            .state = self.state,
            .response = response,
            .registry_session_id = null,
        };
    }

    fn errorResult(self: *RtmpRegistrySession, transaction_id: i32, code: []const u8, description: []const u8) SessionError!SessionResult {
        var object: rtmp.amf0.ObjectMap = .empty;
        defer object.deinit(self.allocator);
        try object.putNoClobber(self.allocator, "level", .{ .string = "error" });
        try object.putNoClobber(self.allocator, "code", .{ .string = code });
        try object.putNoClobber(self.allocator, "description", .{ .string = description });
        const response = try rtmp.command.encode(self.allocator, .{
            .name = "_error",
            .transaction_id = @floatFromInt(transaction_id),
            .arguments = &.{ .null, .{ .object = object } },
        });
        return .{
            .outcome = .command_accepted,
            .state = self.state,
            .response = response,
            .registry_session_id = self.registry_session_id,
        };
    }
};

fn logicalNow() u64 {
    return 0;
}

fn commandString(command: *const rtmp.command.Command, index: usize) ?[]const u8 {
    if (command.arguments.len <= index) return null;
    return switch (command.arguments[index]) {
        .string => |value| value,
        else => null,
    };
}

fn encodeCommandPayload(allocator: std.mem.Allocator, known: rtmp.command.KnownCommand, transaction_id: i32, arguments: []const rtmp.amf0.Value) std.mem.Allocator.Error![]u8 {
    return rtmp.command.encodeKnown(allocator, known, transaction_id, arguments) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => unreachable,
    };
}

test "RTMP command adapter opens publish session and caches sequence metadata" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x52544d50);
    var events = @import("rivulet-observability").EventBus.init(allocator, 64, prng.random());
    defer events.deinit();
    var registry = registry_mod.Registry.init(allocator, 8, 8, 4, prng.random(), &events);
    defer registry.deinit();
    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const tracks = [_]registry_mod.TrackInput{
        .{ .id = "v0", .kind = .video, .codec = .h264, .clock_rate = 90_000, .payload_format = "rtmp-avc" },
        .{ .id = "a0", .kind = .audio, .codec = .aac, .clock_rate = 48_000, .payload_format = "rtmp-aac" },
    };
    const stream = try registry.createStream(.{ .key = key, .tracks = &tracks }, 0);
    var session = RtmpRegistrySession.init(allocator, &registry, stream.id);
    defer session.deinit();

    const connect = try encodeCommandPayload(allocator, .connect, 1, &.{});
    defer allocator.free(connect);
    {
        var result = try session.handleCommandPayload(connect);
        defer result.deinit(allocator);
        try std.testing.expectEqual(CommandState.connected, result.state);
    }

    const publish = try encodeCommandPayload(allocator, .publish, 2, &.{ .null, .{ .string = "camera" }, .{ .string = "live" } });
    defer allocator.free(publish);
    {
        var result = try session.handleCommandPayload(publish);
        defer result.deinit(allocator);
        try std.testing.expectEqual(CommandOutcome.session_opened, result.outcome);
        try std.testing.expectEqual(CommandState.publishing, session.state);
        try std.testing.expectEqual(registry_mod.SessionState.live, session.registrySession().?.state);
        try std.testing.expectEqualStrings("camera", session.streamName());
    }

    const sequence_payload = [_]u8{ 0x17, 0x00, 0, 0, 0, 0x01, 0x64, 0x00, 0x28 };
    const sequence = rtmp.chunk.OwnedMessage{
        .type_id = rtmp.chunk.MessageTypeId.video,
        .stream_id = 1,
        .timestamp = 0,
        .payload = @constCast(&sequence_payload),
    };
    {
        var result = try session.handleMediaMessage(sequence);
        defer result.deinit(allocator);
        try std.testing.expectEqual(CommandOutcome.media_metadata, result.outcome);
        try std.testing.expectEqualSlices(u8, sequence_payload[5..], registry.sequenceMetadata(stream.id, .video).?);
    }
}

test "RTMP command adapter separates publish and play registry sessions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x504c4159);
    var events = @import("rivulet-observability").EventBus.init(allocator, 64, prng.random());
    defer events.deinit();
    var registry = registry_mod.Registry.init(allocator, 8, 8, 4, prng.random(), &events);
    defer registry.deinit();
    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const stream = try registry.createStream(.{ .key = key }, 0);

    var publisher = RtmpRegistrySession.init(allocator, &registry, stream.id);
    defer publisher.deinit();
    var consumer = RtmpRegistrySession.init(allocator, &registry, stream.id);
    defer consumer.deinit();

    const connect = try encodeCommandPayload(allocator, .connect, 1, &.{});
    defer allocator.free(connect);
    {
        var result = try publisher.handleCommandPayload(connect);
        defer result.deinit(allocator);
    }
    {
        var result = try consumer.handleCommandPayload(connect);
        defer result.deinit(allocator);
    }

    const publish = try encodeCommandPayload(allocator, .publish, 2, &.{ .null, .{ .string = "camera" }, .{ .string = "live" } });
    defer allocator.free(publish);
    const play = try encodeCommandPayload(allocator, .play, 3, &.{ .null, .{ .string = "camera" }, .{ .number = 0 } });
    defer allocator.free(play);
    {
        var result = try publisher.handleCommandPayload(publish);
        defer result.deinit(allocator);
    }
    {
        var result = try consumer.handleCommandPayload(play);
        defer result.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 2), registry.sessionCount());
    try std.testing.expectEqual(CommandState.publishing, publisher.state);
    try std.testing.expectEqual(CommandState.playing, consumer.state);

    const close = try encodeCommandPayload(allocator, .close_stream, 4, &.{ .null, .{ .number = 0 } });
    defer allocator.free(close);
    {
        var result = try publisher.handleCommandPayload(close);
        defer result.deinit(allocator);
        try std.testing.expectEqual(CommandOutcome.session_closed, result.outcome);
        try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    }
}

test "RTMP publish policy preflight rejects before registry admission" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x504f4c);
    var events = @import("rivulet-observability").EventBus.init(allocator, 64, prng.random());
    defer events.deinit();
    var registry = registry_mod.Registry.init(allocator, 8, 8, 4, prng.random(), &events);
    defer registry.deinit();
    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const stream = try registry.createStream(.{ .key = key }, 0);
    const Context = struct {
        fn hook(_: *anyopaque, request: *const registry_mod.PolicyRequest) registry_mod.PolicyDecision {
            return if (request.action == .publish_session) .deny else .allow;
        }
    };
    registry.policy_context = @ptrCast(&registry);
    registry.policy_hook = Context.hook;
    var session = RtmpRegistrySession.init(allocator, &registry, stream.id);
    defer session.deinit();

    const connect = try encodeCommandPayload(allocator, .connect, 1, &.{});
    defer allocator.free(connect);
    {
        var result = try session.handleCommandPayload(connect);
        defer result.deinit(allocator);
    }
    const publish = try encodeCommandPayload(allocator, .publish, 2, &.{ .null, .{ .string = "camera" }, .{ .string = "live" } });
    defer allocator.free(publish);
    {
        var result = try session.handleCommandPayload(publish);
        defer result.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
        try std.testing.expectEqual(CommandState.connected, session.state);
        try std.testing.expect(std.mem.indexOf(u8, result.response, "PUBLISH_POLICY_DENIED") != null);
    }
}
