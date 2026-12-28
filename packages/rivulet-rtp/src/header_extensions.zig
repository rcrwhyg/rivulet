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

pub const ElementView = struct {
    id: u8,
    data: []const u8,
    header_offset: usize,
    data_offset: usize,
};

pub const Termination = enum {
    end,
    reserved_id,
    zero_id_with_length,
    truncated_element,
};

pub const Format = enum {
    one_byte,
    two_byte,
};

pub const Iterator = struct {
    input: []const u8,
    format: Format,
    cursor: usize = 0,
    terminated: bool = false,
    termination: Termination = .end,

    pub fn initOneByte(input: []const u8) Iterator {
        return .{ .input = input, .format = .one_byte };
    }

    pub fn initTwoByte(input: []const u8) Iterator {
        return .{ .input = input, .format = .two_byte };
    }

    pub fn next(self: *Iterator) ?ElementView {
        if (self.terminated) return null;
        return switch (self.format) {
            .one_byte => self.nextOneByte(),
            .two_byte => self.nextTwoByte(),
        };
    }

    pub fn terminationReason(self: *const Iterator) Termination {
        return self.termination;
    }

    fn finish(self: *Iterator, reason: Termination) void {
        self.terminated = true;
        self.termination = reason;
    }

    fn nextOneByte(self: *Iterator) ?ElementView {
        while (self.cursor < self.input.len) {
            const header_offset = self.cursor;
            const header = self.input[self.cursor];
            self.cursor += 1;
            if (header == 0) continue;
            const id = header >> 4;
            if (id == 15) {
                self.finish(.reserved_id);
                return null;
            }
            if (id == 0) {
                self.finish(.zero_id_with_length);
                return null;
            }
            const length: usize = (header & 0x0f) + 1;
            if (self.input.len - self.cursor < length) {
                self.finish(.truncated_element);
                return null;
            }
            const data_offset = self.cursor;
            self.cursor += length;
            return .{
                .id = id,
                .data = self.input[data_offset..self.cursor],
                .header_offset = header_offset,
                .data_offset = data_offset,
            };
        }
        self.finish(.end);
        return null;
    }

    fn nextTwoByte(self: *Iterator) ?ElementView {
        while (self.cursor < self.input.len) {
            const header_offset = self.cursor;
            const id = self.input[self.cursor];
            if (id == 0) {
                self.cursor += 1;
                continue;
            }
            if (self.input.len - self.cursor < 2) {
                self.finish(.truncated_element);
                return null;
            }
            const length: usize = self.input[self.cursor + 1];
            const data_offset = self.cursor + 2;
            if (self.input.len - data_offset < length) {
                self.finish(.truncated_element);
                return null;
            }
            self.cursor = data_offset + length;
            return .{
                .id = id,
                .data = self.input[data_offset..self.cursor],
                .header_offset = header_offset,
                .data_offset = data_offset,
            };
        }
        self.finish(.end);
        return null;
    }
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

pub fn validateOneByte(input: []const u8) Error!void {
    if (input.len % 4 != 0) return error.ProtocolViolation;
    var iterator = Iterator.initOneByte(input);
    try validateIterator(&iterator);
}

pub fn validateTwoByte(input: []const u8) Error!void {
    if (input.len % 4 != 0) return error.ProtocolViolation;
    var iterator = Iterator.initTwoByte(input);
    try validateIterator(&iterator);
}

pub fn validateProfile(profile: u16, input: []const u8) Error!void {
    if (profile == one_byte_profile) {
        return validateOneByte(input);
    }
    if (isTwoByteProfile(profile)) {
        return validateTwoByte(input);
    }
    return;
}

pub fn isTwoByteProfile(profile: u16) bool {
    return profile >= two_byte_profile_min and profile <= two_byte_profile_max;
}

fn validateIterator(iterator: *Iterator) Error!void {
    var seen: [4]u64 = @splat(0);
    while (iterator.next()) |element| {
        const word_index: usize = element.id / 64;
        const bit_index: u6 = @intCast(element.id % 64);
        const bit = @as(u64, 1) << bit_index;
        if ((seen[word_index] & bit) != 0) return error.ProtocolViolation;
        seen[word_index] |= bit;
    }
    if (iterator.termination == .truncated_element) {
        return error.ProtocolViolation;
    }
}

pub fn findOneByte(input: []const u8, id: u8) Error!?[]const u8 {
    if (id == 0 or id > max_one_byte_id) return error.ProtocolViolation;
    try validateOneByte(input);
    var iterator = Iterator.initOneByte(input);
    while (iterator.next()) |element| {
        if (element.id == id) return element.data;
    }
    return null;
}

pub fn findTwoByte(input: []const u8, id: u8) Error!?[]const u8 {
    if (id == 0) return error.ProtocolViolation;
    try validateTwoByte(input);
    var iterator = Iterator.initTwoByte(input);
    while (iterator.next()) |element| {
        if (element.id == id) return element.data;
    }
    return null;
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
    try std.testing.expect((try findOneByte(&reserved_one_byte, 1)) == null);
}

test "RFC 8285 one-byte iterator reports padding and early termination" {
    const input = [_]u8{ 0x00, 0x10, 'a', 0xf5 };
    var iterator = Iterator.initOneByte(&input);
    const element = iterator.next().?;
    try std.testing.expectEqual(@as(u8, 1), element.id);
    try std.testing.expectEqualStrings("a", element.data);
    try std.testing.expectEqual(@as(usize, 1), element.header_offset);
    try std.testing.expectEqual(@as(usize, 2), element.data_offset);
    try std.testing.expect(iterator.next() == null);
    try std.testing.expectEqual(Termination.reserved_id, iterator.terminationReason());

    const zero_with_length = [_]u8{ 0x21, 'a', 'b', 0x0f };
    var zero_iterator = Iterator.initOneByte(&zero_with_length);
    try std.testing.expectEqual(@as(u8, 2), zero_iterator.next().?.id);
    try std.testing.expect(zero_iterator.next() == null);
    try std.testing.expectEqual(
        Termination.zero_id_with_length,
        zero_iterator.terminationReason(),
    );

    const truncated = [_]u8{ 0x23, 'a', 'b' };
    var truncated_iterator = Iterator.initOneByte(&truncated);
    try std.testing.expect(truncated_iterator.next() == null);
    try std.testing.expectEqual(
        Termination.truncated_element,
        truncated_iterator.terminationReason(),
    );
}

test "RFC 8285 two-byte iterator handles padding and truncation" {
    const input = [_]u8{ 0x00, 0x02, 0x02, 'h', 'i', 0x00, 0x00, 0x00 };
    var iterator = Iterator.initTwoByte(&input);
    const element = iterator.next().?;
    try std.testing.expectEqual(@as(u8, 2), element.id);
    try std.testing.expectEqualStrings("hi", element.data);
    try std.testing.expectEqual(@as(usize, 1), element.header_offset);
    try std.testing.expectEqual(@as(usize, 3), element.data_offset);
    try std.testing.expect(iterator.next() == null);
    try std.testing.expectEqual(Termination.end, iterator.terminationReason());

    const truncated = [_]u8{ 0x01, 0x03, 'a' };
    var truncated_iterator = Iterator.initTwoByte(&truncated);
    try std.testing.expect(truncated_iterator.next() == null);
    try std.testing.expectEqual(
        Termination.truncated_element,
        truncated_iterator.terminationReason(),
    );
}

test "RFC 8285 profile validation preserves unknown profiles" {
    const valid_one = [_]u8{ 0x10, 'a', 0xf1, 0x00 };
    try validateProfile(one_byte_profile, &valid_one);
    const valid_two = [_]u8{ 0x01, 0x01, 'a', 0x00 };
    try validateProfile(two_byte_profile_min, &valid_two);

    const duplicate = [_]u8{ 0x10, 'a', 0x10, 'b' };
    try std.testing.expectError(
        error.ProtocolViolation,
        validateProfile(one_byte_profile, &duplicate),
    );
    const duplicate_two = [_]u8{
        0x01, 0x01, 'a', 0x01, 0x01, 'b', 0x00, 0x00,
    };
    try std.testing.expectError(
        error.ProtocolViolation,
        validateProfile(two_byte_profile_min, &duplicate_two),
    );
    const truncated = [_]u8{ 0x23, 'a', 'b', 0x00 };
    try std.testing.expectError(
        error.ProtocolViolation,
        validateProfile(one_byte_profile, &truncated),
    );

    const unknown = [_]u8{ 0xff, 0x01, 0x02 };
    try validateProfile(0x1234, &unknown);
}
