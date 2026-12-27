const std = @import("std");

pub const Error = error{
    ProtocolViolation,
    OutOfMemory,
};

pub const one_byte_profile: u16 = 0xbede;
pub const two_byte_profile_min: u16 = 0x1000;
pub const two_byte_profile_max: u16 = 0x100f;
pub const max_one_byte_id = 14;
pub const max_two_byte_id = 255;

pub const Element = struct {
    id: u8,
    data: []const u8,
};

pub fn encodeOneByte(
    allocator: std.mem.Allocator,
    elements: []const Element,
) Error![]u8 {
    var length: usize = 0;
    for (elements, 0..) |element, index| {
        if (element.id == 0 or element.id > max_one_byte_id or
            element.data.len == 0 or element.data.len > 16) return error.ProtocolViolation;
        for (elements[0..index]) |previous| {
            if (previous.id == element.id) return error.ProtocolViolation;
        }
        length += 1 + element.data.len;
    }
    const padded_length = std.mem.alignForward(usize, length, 4);
    const output = allocator.alloc(u8, padded_length) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    @memset(output, 0);
    var cursor: usize = 0;
    for (elements) |element| {
        output[cursor] = (element.id << 4) | @as(u8, @intCast(element.data.len - 1));
        cursor += 1;
        @memcpy(output[cursor..][0..element.data.len], element.data);
        cursor += element.data.len;
    }
    return output;
}

pub fn encodeTwoByte(
    allocator: std.mem.Allocator,
    elements: []const Element,
) Error![]u8 {
    var length: usize = 0;
    for (elements, 0..) |element, index| {
        if (element.id == 0 or element.data.len > 255) return error.ProtocolViolation;
        for (elements[0..index]) |previous| {
            if (previous.id == element.id) return error.ProtocolViolation;
        }
        length += 2 + element.data.len;
    }
    const padded_length = std.mem.alignForward(usize, length, 4);
    const output = allocator.alloc(u8, padded_length) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    @memset(output, 0);
    var cursor: usize = 0;
    for (elements) |element| {
        output[cursor] = element.id;
        output[cursor + 1] = @intCast(element.data.len);
        cursor += 2;
        @memcpy(output[cursor..][0..element.data.len], element.data);
        cursor += element.data.len;
    }
    return output;
}

pub fn findOneByte(input: []const u8, id: u8) Error!?[]const u8 {
    if (id == 0 or id > max_one_byte_id or input.len % 4 != 0) return error.ProtocolViolation;
    var cursor: usize = 0;
    var found: ?[]const u8 = null;
    while (cursor < input.len) {
        const header = input[cursor];
        cursor += 1;
        if (header == 0) continue;
        const element_id = header >> 4;
        if (element_id == 15) return error.ProtocolViolation;
        const length: usize = (header & 0x0f) + 1;
        if (input.len < cursor + length) return error.ProtocolViolation;
        if (element_id == id) {
            if (found != null) return error.ProtocolViolation;
            found = input[cursor..][0..length];
        }
        cursor += length;
    }
    return found;
}

pub fn findTwoByte(input: []const u8, id: u8) Error!?[]const u8 {
    if (id == 0 or input.len % 4 != 0) return error.ProtocolViolation;
    var cursor: usize = 0;
    var found: ?[]const u8 = null;
    while (cursor < input.len) {
        const element_id = input[cursor];
        cursor += 1;
        if (element_id == 0) continue;
        if (cursor >= input.len) return error.ProtocolViolation;
        const length: usize = input[cursor];
        cursor += 1;
        if (input.len < cursor + length) return error.ProtocolViolation;
        if (element_id == id) {
            if (found != null) return error.ProtocolViolation;
            found = input[cursor..][0..length];
        }
        cursor += length;
    }
    return found;
}

test "RTP one-byte and two-byte header extensions round trip" {
    const allocator = std.testing.allocator;
    const elements = [_]Element{
        .{ .id = 1, .data = "mid" },
        .{ .id = 3, .data = &.{ 1, 2, 3, 4 } },
    };
    const one = try encodeOneByte(allocator, &elements);
    defer allocator.free(one);
    try std.testing.expectEqualStrings("mid", (try findOneByte(one, 1)).?);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, (try findOneByte(one, 3)).?);

    const two = try encodeTwoByte(allocator, &elements);
    defer allocator.free(two);
    try std.testing.expectEqualStrings("mid", (try findTwoByte(two, 1)).?);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, (try findTwoByte(two, 3)).?);
}

test "RTP header extension rejects invalid IDs and duplicate elements" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.ProtocolViolation,
        encodeOneByte(allocator, &.{.{ .id = 15, .data = "x" }}),
    );
    const duplicate = [_]u8{ 0x10, 'a', 0x10, 'b' };
    try std.testing.expectError(error.ProtocolViolation, findOneByte(&duplicate, 1));
    const reserved_one_byte = [_]u8{ 0xf1, 0, 0, 0 };
    try std.testing.expectError(error.ProtocolViolation, findOneByte(&reserved_one_byte, 1));
}
