const std = @import("std");
const amf0 = @import("amf0.zig");

pub const CommandError = error{
    ProtocolViolation,
    InvalidTransactionId,
    UnsupportedCommand,
    OutOfMemory,
};

pub const DecodeError = CommandError || amf0.AmfError;

pub const Value = amf0.Value;
pub const ObjectMap = amf0.ObjectMap;

pub const KnownCommand = enum(u8) {
    connect,
    call,
    create_stream,
    release_stream,
    delete_stream,
    publish,
    play,
    play2,
    pause,
    seek,
    receive_audio,
    receive_video,
    close_stream,
    on_status,
    result,
    @"error",

    pub fn fromName(name: []const u8) ?KnownCommand {
        if (std.mem.eql(u8, name, "connect")) return .connect;
        if (std.mem.eql(u8, name, "call")) return .call;
        if (std.mem.eql(u8, name, "createStream")) return .create_stream;
        if (std.mem.eql(u8, name, "releaseStream")) return .release_stream;
        if (std.mem.eql(u8, name, "deleteStream")) return .delete_stream;
        if (std.mem.eql(u8, name, "publish")) return .publish;
        if (std.mem.eql(u8, name, "play")) return .play;
        if (std.mem.eql(u8, name, "play2")) return .play2;
        if (std.mem.eql(u8, name, "pause")) return .pause;
        if (std.mem.eql(u8, name, "seek")) return .seek;
        if (std.mem.eql(u8, name, "receiveAudio")) return .receive_audio;
        if (std.mem.eql(u8, name, "receiveVideo")) return .receive_video;
        if (std.mem.eql(u8, name, "closeStream")) return .close_stream;
        if (std.mem.eql(u8, name, "onStatus")) return .on_status;
        if (std.mem.eql(u8, name, "_result")) return .result;
        if (std.mem.eql(u8, name, "_error")) return .@"error";
        return null;
    }

    pub fn wireName(self: KnownCommand) []const u8 {
        return switch (self) {
            .connect => "connect",
            .call => "call",
            .create_stream => "createStream",
            .release_stream => "releaseStream",
            .delete_stream => "deleteStream",
            .publish => "publish",
            .play => "play",
            .play2 => "play2",
            .pause => "pause",
            .seek => "seek",
            .receive_audio => "receiveAudio",
            .receive_video => "receiveVideo",
            .close_stream => "closeStream",
            .on_status => "onStatus",
            .result => "_result",
            .@"error" => "_error",
        };
    }
};

pub const Command = struct {
    name: []const u8,
    transaction_id: f64,
    arguments: []const Value,

    pub fn known(self: *const Command) ?KnownCommand {
        return KnownCommand.fromName(self.name);
    }

    pub fn transactionInteger(self: *const Command) ?i32 {
        if (!std.math.isFinite(self.transaction_id)) return null;
        const rounded = @round(self.transaction_id);
        if (@abs(self.transaction_id - rounded) > 0.000001) return null;
        if (rounded < std.math.minInt(i32) or rounded > std.math.maxInt(i32)) return null;
        return @intFromFloat(rounded);
    }
};

pub const ParsedCommand = struct {
    arena: *std.heap.ArenaAllocator,
    command: Command,

    pub fn deinit(self: *ParsedCommand) void {
        const child_allocator = self.arena.child_allocator;
        self.arena.deinit();
        child_allocator.destroy(self.arena);
        self.* = undefined;
    }
};

/// Decodes one RTMP AMF0 command message payload.
///
/// The first value is the command name, the second is its transaction id, and
/// every following value is an argument. Strings and object keys borrow the
/// input payload; the arena owns the value graph.
pub fn decode(
    allocator: std.mem.Allocator,
    payload: []const u8,
) (DecodeError || std.mem.Allocator.Error)!ParsedCommand {
    const parsed = try amf0.decodeAll(allocator, payload);
    errdefer @constCast(&parsed).deinit();
    if (parsed.values.len < 2) return error.ProtocolViolation;
    if (parsed.values[0] != .string) return error.ProtocolViolation;
    if (parsed.values[1] != .number) return error.ProtocolViolation;

    const arena = parsed.arena;
    const arguments = try arena.allocator().dupe(Value, parsed.values[2..]);
    const command: Command = .{
        .name = parsed.values[0].string,
        .transaction_id = parsed.values[1].number,
        .arguments = arguments,
    };
    if (command.transactionInteger() == null) return error.InvalidTransactionId;
    return .{ .arena = arena, .command = command };
}

pub fn encode(
    allocator: std.mem.Allocator,
    command: Command,
) (CommandError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (command.transactionInteger() == null) return error.InvalidTransactionId;
    var values: std.ArrayListUnmanaged(Value) = .empty;
    defer values.deinit(allocator);
    try values.ensureTotalCapacity(allocator, command.arguments.len + 2);
    values.appendAssumeCapacity(.{ .string = command.name });
    values.appendAssumeCapacity(.{ .number = command.transaction_id });
    for (command.arguments) |argument| values.appendAssumeCapacity(argument);
    return amf0.encodeAll(allocator, values.items);
}

pub fn encodeKnown(
    allocator: std.mem.Allocator,
    known: KnownCommand,
    transaction_id: i32,
    arguments: []const Value,
) (CommandError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    return encode(allocator, .{
        .name = known.wireName(),
        .transaction_id = @floatFromInt(transaction_id),
        .arguments = arguments,
    });
}

test "decodes and classifies a connect command payload" {
    var connection: ObjectMap = .empty;
    try connection.putNoClobber(std.testing.allocator, "app", .{ .string = "live" });
    try connection.putNoClobber(std.testing.allocator, "type", .{ .string = "nonprivate" });
    try connection.putNoClobber(std.testing.allocator, "fpad", .{ .boolean = false });
    defer connection.deinit(std.testing.allocator);

    const arguments = [_]Value{
        .null,
        .{ .object = connection },
        .{ .number = 10000 },
    };
    const wire = try encodeKnown(std.testing.allocator, .connect, 1, &arguments);
    defer std.testing.allocator.free(wire);

    var parsed = try decode(std.testing.allocator, wire);
    defer parsed.deinit();
    try std.testing.expectEqual(KnownCommand.connect, parsed.command.known().?);
    try std.testing.expectEqualStrings("connect", parsed.command.name);
    try std.testing.expectEqual(@as(i32, 1), parsed.command.transactionInteger().?);
    try std.testing.expectEqual(@as(usize, 3), parsed.command.arguments.len);
    try std.testing.expect(parsed.command.arguments[0] == .null);
    const object = parsed.command.arguments[1].object;
    try std.testing.expectEqualStrings("live", object.get("app").?.string);
    try std.testing.expectEqualStrings("nonprivate", object.get("type").?.string);
    try std.testing.expectEqual(@as(f64, 10000), parsed.command.arguments[2].number);
}

test "encodes and decodes publish and result envelopes" {
    const publish_arguments = [_]Value{
        .null,
        .{ .string = "camera-lobby-01" },
        .{ .string = "live" },
    };
    const publish = try encodeKnown(std.testing.allocator, .publish, 3, &publish_arguments);
    defer std.testing.allocator.free(publish);
    var parsed_publish = try decode(std.testing.allocator, publish);
    defer parsed_publish.deinit();
    try std.testing.expectEqual(KnownCommand.publish, parsed_publish.command.known().?);
    try std.testing.expectEqualStrings(
        "camera-lobby-01",
        parsed_publish.command.arguments[1].string,
    );

    var status_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer status_arena.deinit();
    var status: ObjectMap = .empty;
    try status.putNoClobber(status_arena.allocator(), "level", .{ .string = "status" });
    try status.putNoClobber(
        status_arena.allocator(),
        "code",
        .{ .string = "NetStream.Publish.Start" },
    );
    const result_arguments = [_]Value{ .null, .{ .object = status } };
    const result = try encodeKnown(std.testing.allocator, .result, 3, &result_arguments);
    defer std.testing.allocator.free(result);
    var parsed_result = try decode(std.testing.allocator, result);
    defer parsed_result.deinit();
    try std.testing.expectEqual(KnownCommand.result, parsed_result.command.known().?);
    try std.testing.expectEqualStrings(
        "NetStream.Publish.Start",
        parsed_result.command.arguments[1].object.get("code").?.string,
    );
}

test "command decoder rejects malformed and non-integral transactions" {
    try std.testing.expectError(error.ProtocolViolation, decode(std.testing.allocator, &.{0x05}));
    try std.testing.expectError(
        error.ProtocolViolation,
        decode(std.testing.allocator, &.{ 0x05, 0x05 }),
    );

    var command: Command = .{ .name = "play", .transaction_id = 1.5, .arguments = &.{} };
    try std.testing.expectEqual(@as(?i32, null), command.transactionInteger());
    command.transaction_id = 2;
    try std.testing.expectEqual(@as(?i32, 2), command.transactionInteger());

    const wire = try encode(std.testing.allocator, command);
    defer std.testing.allocator.free(wire);
    var parsed = try decode(std.testing.allocator, wire);
    defer parsed.deinit();
    try std.testing.expectEqual(KnownCommand.play, parsed.command.known().?);
}
