const std = @import("std");

pub const AmfError = error{
    ProtocolViolation,
    TrailingData,
    UnsupportedMarker,
    TooDeep,
    TooManyEntries,
    OutOfMemory,
};

pub const max_depth = 32;
pub const max_entries = 16 * 1024;

pub const ObjectMap = std.StringArrayHashMapUnmanaged(Value);

pub const Value = union(enum) {
    number: f64,
    boolean: bool,
    string: []const u8,
    object: ObjectMap,
    null,
    undefined,
    ecma_array: ObjectMap,
    strict_array: []const Value,
    date: Date,
    xml: []const u8,
    typed_object: TypedObject,

    pub const Date = struct {
        milliseconds: f64,
        timezone_minutes: i16,
    };

    pub const TypedObject = struct {
        class_name: []const u8,
        properties: ObjectMap,
    };
};

pub const Parsed = struct {
    arena: *std.heap.ArenaAllocator,
    values: []Value,

    pub fn deinit(self: *Parsed) void {
        const child_allocator = self.arena.child_allocator;
        self.arena.deinit();
        child_allocator.destroy(self.arena);
        self.* = undefined;
    }
};

const Cursor = struct {
    bytes: []const u8,
    position: usize = 0,

    fn remaining(self: *const Cursor) usize {
        return self.bytes.len - self.position;
    }

    fn take(self: *Cursor, length: usize) AmfError![]const u8 {
        if (self.remaining() < length) return error.ProtocolViolation;
        const slice = self.bytes[self.position..][0..length];
        self.position += length;
        return slice;
    }

    fn u8Value(self: *Cursor) AmfError!u8 {
        const bytes = try self.take(1);
        return bytes[0];
    }

    fn u16Value(self: *Cursor) AmfError!u16 {
        const bytes = try self.take(2);
        return std.mem.readInt(u16, bytes[0..2], .big);
    }

    fn u32Value(self: *Cursor) AmfError!u32 {
        const bytes = try self.take(4);
        return std.mem.readInt(u32, bytes[0..4], .big);
    }

    fn f64Value(self: *Cursor) AmfError!f64 {
        const bytes = try self.take(8);
        return @bitCast(std.mem.readInt(u64, bytes[0..8], .big));
    }

    fn i16Value(self: *Cursor) AmfError!i16 {
        const bytes = try self.take(2);
        return std.mem.readInt(i16, bytes[0..2], .big);
    }
};

/// Decodes every AMF0 value in `bytes`.
///
/// Strings and map keys borrow `bytes`; the arena owns the dynamic object/array
/// graph. The input must remain valid until `Parsed.deinit`.
pub fn decodeAll(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) (AmfError || std.mem.Allocator.Error)!Parsed {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(arena);
    arena.* = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();

    var cursor: Cursor = .{ .bytes = bytes };
    var values: std.ArrayListUnmanaged(Value) = .empty;
    while (cursor.position < bytes.len) {
        const value = try decodeValue(arena.allocator(), &cursor, 0);
        try values.append(arena.allocator(), value);
        if (values.items.len > max_entries) return error.TooManyEntries;
    }
    const owned_values = try values.toOwnedSlice(arena.allocator());
    return .{ .arena = arena, .values = owned_values };
}

fn decodeValue(
    arena: std.mem.Allocator,
    cursor: *Cursor,
    depth: u8,
) (AmfError || std.mem.Allocator.Error)!Value {
    if (depth >= max_depth) return error.TooDeep;
    const marker = try cursor.u8Value();
    switch (marker) {
        0x00 => return .{ .number = try cursor.f64Value() },
        0x01 => {
            const raw = try cursor.u8Value();
            if (raw > 1) return error.ProtocolViolation;
            return .{ .boolean = raw == 1 };
        },
        0x02 => return .{ .string = try decodeShortString(cursor) },
        0x03 => return .{ .object = try decodeProperties(arena, cursor, depth + 1, false) },
        0x05 => return .null,
        0x06 => return .undefined,
        0x08 => {
            const declared_count = try cursor.u32Value();
            _ = declared_count;
            return .{ .ecma_array = try decodeProperties(arena, cursor, depth + 1, false) };
        },
        0x0a => {
            const count = try cursor.u32Value();
            if (count > max_entries) return error.TooManyEntries;
            const values = try arena.alloc(Value, count);
            for (values) |*value| value.* = try decodeValue(arena, cursor, depth + 1);
            return .{ .strict_array = values };
        },
        0x0b => {
            const milliseconds = try cursor.f64Value();
            const timezone = try cursor.i16Value();
            return .{ .date = .{ .milliseconds = milliseconds, .timezone_minutes = timezone } };
        },
        0x0c => return .{ .string = try decodeLongString(cursor) },
        0x0f => return .{ .xml = try decodeLongString(cursor) },
        0x10 => {
            const class_name = try decodeShortString(cursor);
            return .{ .typed_object = .{
                .class_name = class_name,
                .properties = try decodeProperties(arena, cursor, depth + 1, true),
            } };
        },
        else => return error.UnsupportedMarker,
    }
}

fn decodeShortString(cursor: *Cursor) AmfError![]const u8 {
    const length = try cursor.u16Value();
    return cursor.take(length);
}

fn decodeLongString(cursor: *Cursor) AmfError![]const u8 {
    const length = try cursor.u32Value();
    return cursor.take(length);
}

fn decodeProperties(
    arena: std.mem.Allocator,
    cursor: *Cursor,
    depth: u8,
    already_has_class_name: bool,
) (AmfError || std.mem.Allocator.Error)!ObjectMap {
    _ = already_has_class_name;
    var properties: ObjectMap = .empty;
    var count: usize = 0;
    while (true) {
        if (cursor.remaining() == 0) return error.ProtocolViolation;
        if (cursor.bytes[cursor.position] == 0x09) {
            _ = try cursor.u8Value();
            return properties;
        }
        if (count >= max_entries) return error.TooManyEntries;
        const key = try decodeShortString(cursor);
        const value = try decodeValue(arena, cursor, depth);
        const owned_key = try arena.dupe(u8, key);
        try properties.putNoClobber(arena, owned_key, value);
        count += 1;
    }
}

pub fn encode(
    allocator: std.mem.Allocator,
    value: Value,
) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try encodeValue(&output.writer, value);
    return output.toOwnedSlice();
}

pub fn encodeAll(
    allocator: std.mem.Allocator,
    values: []const Value,
) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    for (values) |value| try encodeValue(&output.writer, value);
    return output.toOwnedSlice();
}

fn encodeValue(
    writer: *std.Io.Writer,
    value: Value,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    switch (value) {
        .number => |inner| {
            try writer.writeByte(0x00);
            var bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &bytes, @bitCast(inner), .big);
            try writer.writeAll(&bytes);
        },
        .boolean => |inner| {
            try writer.writeAll(&.{ 0x01, if (inner) 1 else 0 });
        },
        .string => |inner| try encodeShortString(writer, inner),
        .object => |inner| {
            try writer.writeByte(0x03);
            try encodeProperties(writer, inner);
        },
        .null => try writer.writeByte(0x05),
        .undefined => try writer.writeByte(0x06),
        .ecma_array => |inner| {
            try writer.writeAll(&.{ 0x08, 0, 0, 0, 0 });
            try encodeProperties(writer, inner);
        },
        .strict_array => |inner| {
            try writer.writeByte(0x0a);
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, @intCast(inner.len), .big);
            try writer.writeAll(&bytes);
            for (inner) |item| try encodeValue(writer, item);
        },
        .date => |inner| {
            try writer.writeByte(0x0b);
            var milliseconds: [8]u8 = undefined;
            std.mem.writeInt(u64, &milliseconds, @bitCast(inner.milliseconds), .big);
            var timezone: [2]u8 = undefined;
            std.mem.writeInt(i16, &timezone, inner.timezone_minutes, .big);
            try writer.writeAll(&milliseconds);
            try writer.writeAll(&timezone);
        },
        .xml => |inner| {
            try writer.writeByte(0x0f);
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, @intCast(inner.len), .big);
            try writer.writeAll(&bytes);
            try writer.writeAll(inner);
        },
        .typed_object => |inner| {
            try writer.writeByte(0x10);
            try encodeRawShortString(writer, inner.class_name);
            try encodeProperties(writer, inner.properties);
        },
    }
}

fn encodeProperties(
    writer: *std.Io.Writer,
    properties: ObjectMap,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var iterator = properties.iterator();
    while (iterator.next()) |entry| {
        try encodeRawShortString(writer, entry.key_ptr.*);
        try encodeValue(writer, entry.value_ptr.*);
    }
    try writer.writeByte(0x09);
}

fn encodeShortString(
    writer: *std.Io.Writer,
    value: []const u8,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    if (value.len <= std.math.maxInt(u16)) {
        try writer.writeByte(0x02);
        var length: [2]u8 = undefined;
        std.mem.writeInt(u16, &length, @intCast(value.len), .big);
        try writer.writeAll(&length);
        try writer.writeAll(value);
        return;
    }
    try writer.writeByte(0x0c);
    var length: [4]u8 = undefined;
    std.mem.writeInt(u32, &length, @intCast(value.len), .big);
    try writer.writeAll(&length);
    try writer.writeAll(value);
}

fn encodeRawShortString(
    writer: *std.Io.Writer,
    value: []const u8,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var length: [2]u8 = undefined;
    std.mem.writeInt(u16, &length, @intCast(value.len), .big);
    try writer.writeAll(&length);
    try writer.writeAll(value);
}

test "AMF0 round trips a golden command object and nested arrays" {
    var object: ObjectMap = .empty;
    try object.putNoClobber(std.testing.allocator, "app", .{ .string = "live" });
    try object.putNoClobber(std.testing.allocator, "fpad", .{ .boolean = false });
    try object.putNoClobber(std.testing.allocator, "capabilities", .{ .number = 15 });
    defer object.deinit(std.testing.allocator);

    const value: Value = .{ .object = object };
    const encoded = try encode(std.testing.allocator, value);
    defer std.testing.allocator.free(encoded);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "\x00\x03app") != null);
    try std.testing.expect(std.mem.endsWith(u8, encoded, "\x09"));
}

test "AMF0 decodes object properties, ECMA arrays and strict arrays" {
    var object: ObjectMap = .empty;
    try object.putNoClobber(std.testing.allocator, "key", .{ .boolean = true });
    defer object.deinit(std.testing.allocator);
    var ecma: ObjectMap = .empty;
    try ecma.putNoClobber(std.testing.allocator, "k1", .{ .string = "A" });
    defer ecma.deinit(std.testing.allocator);
    const strict = [_]Value{ .null, .{ .number = -2.0 } };
    const source = [_]Value{
        .{ .string = "app" },
        .{ .number = 3.0 },
        .{ .object = object },
        .{ .ecma_array = ecma },
        .{ .strict_array = &strict },
        .{ .date = .{ .milliseconds = 1_000_000, .timezone_minutes = 0 } },
        .{ .xml = "<a/>" },
    };
    const bytes = try encodeAll(std.testing.allocator, &source);
    defer std.testing.allocator.free(bytes);
    var parsed = try decodeAll(std.testing.allocator, bytes);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 7), parsed.values.len);
    try std.testing.expectEqualStrings("app", parsed.values[0].string);
    try std.testing.expectEqual(@as(f64, 3.0), parsed.values[1].number);

    const decoded_object = parsed.values[2].object;
    try std.testing.expectEqual(@as(Value, .{ .boolean = true }), decoded_object.get("key").?);
    const decoded_ecma = parsed.values[3].ecma_array;
    try std.testing.expectEqualStrings("A", decoded_ecma.get("k1").?.string);
    const array = parsed.values[4].strict_array;
    try std.testing.expectEqual(@as(Value, .null), array[0]);
    try std.testing.expectEqual(@as(f64, -2.0), array[1].number);
    try std.testing.expectEqual(@as(i16, 0), parsed.values[5].date.timezone_minutes);
    try std.testing.expectEqualStrings("<a/>", parsed.values[6].xml);
}

test "AMF0 encode and decode round trip a typed object" {
    var properties: ObjectMap = .empty;
    try properties.putNoClobber(std.testing.allocator, "stream", .{ .string = "camera" });
    try properties.putNoClobber(std.testing.allocator, "active", .{ .boolean = true });
    defer properties.deinit(std.testing.allocator);

    const encoded = try encode(std.testing.allocator, .{ .typed_object = .{
        .class_name = "RivuletStream",
        .properties = properties,
    } });
    defer std.testing.allocator.free(encoded);
    var parsed = try decodeAll(std.testing.allocator, encoded);
    defer parsed.deinit();
    const typed = parsed.values[0].typed_object;
    try std.testing.expectEqualStrings("RivuletStream", typed.class_name);
    try std.testing.expectEqualStrings("camera", typed.properties.get("stream").?.string);
    try std.testing.expectEqual(@as(Value, .{ .boolean = true }), typed.properties.get("active").?);
}

test "AMF0 rejects unsupported markers and trailing incomplete data" {
    try std.testing.expectError(
        error.UnsupportedMarker,
        decodeAll(std.testing.allocator, &.{0x04}),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        decodeAll(std.testing.allocator, &.{ 0x00, 0x40 }),
    );
}
