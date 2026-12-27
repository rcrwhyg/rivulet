const std = @import("std");

/// Bounded RFC 5389/8489 STUN wire codec used by the Phase 5 ICE-lite core.
/// This module accepts borrowed datagrams and returns allocated wire frames; it
/// owns no sockets, timers, transactions or ICE state.
pub const StunError = error{
    ProtocolViolation,
    UnsupportedVersion,
    UnsupportedMethod,
    Truncated,
    TrailingData,
    PacketTooLarge,
    InvalidTransaction,
    InvalidAddress,
    InvalidAttribute,
    InvalidFingerprint,
    InvalidErrorCode,
    InvalidMessageIntegrity,
    InvalidState,
} || std.mem.Allocator.Error;

pub const Error = StunError;

pub const magic_cookie: u32 = 0x2112A442;
/// Network-order bytes of the fixed RFC 5389 magic cookie.
const magic_cookie_bytes: [4]u8 = .{ 0x21, 0x12, 0xA4, 0x42 };
pub const header_length = 20;
pub const transaction_id_length = 12;
pub const max_message = 1500;
pub const fingerprint_xor: u32 = 0x5354554E;

pub const attribute_mapped_address: u16 = 0x0001;
pub const attribute_username: u16 = 0x0006;
pub const attribute_message_integrity: u16 = 0x0008;
pub const attribute_error_code: u16 = 0x0009;
pub const attribute_unknown_attributes: u16 = 0x000A;
pub const attribute_realm: u16 = 0x0014;
pub const attribute_nonce: u16 = 0x0015;
pub const attribute_xor_mapped_address: u16 = 0x0020;
pub const attribute_priority: u16 = 0x0024;
pub const attribute_use_candidate: u16 = 0x0025;
pub const attribute_software: u16 = 0x8022;
pub const attribute_alternate_server: u16 = 0x8023;
pub const attribute_fingerprint: u16 = 0x8028;
pub const attribute_ice_controlled: u16 = 0x8029;
pub const attribute_ice_controlling: u16 = 0x802A;

pub const MessageClass = enum(u2) {
    request = 0,
    indication = 1,
    success_response = 2,
    error_response = 3,
};

pub const Method = enum(u12) {
    binding = 0x001,
    allocate = 0x003,
    refresh = 0x004,
    send = 0x006,
    data = 0x007,
    create_permission = 0x008,
    channel_bind = 0x009,
    _,

    pub fn fromRaw(raw: u12) StunError!Method {
        return std.enums.fromInt(Method, raw) orelse error.UnsupportedMethod;
    }
};

pub const AddressFamily = enum(u8) {
    ipv4 = 1,
    ipv6 = 2,
};

pub const Address = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,

    pub fn family(self: Address) AddressFamily {
        return switch (self) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
    }

    pub fn byteLength(self: Address) usize {
        return switch (self) {
            .ipv4 => 4,
            .ipv6 => 16,
        };
    }

    pub fn eql(self: Address, other: Address) bool {
        if (self.family() != other.family()) return false;
        const self_bytes: []const u8 = switch (self) {
            .ipv4 => |bytes| bytes[0..],
            .ipv6 => |bytes| bytes[0..],
        };
        const other_bytes: []const u8 = switch (other) {
            .ipv4 => |bytes| bytes[0..],
            .ipv6 => |bytes| bytes[0..],
        };
        return std.mem.eql(u8, self_bytes, other_bytes);
    }
};

pub const Endpoint = struct {
    address: Address,
    port: u16,
};

pub const Attribute = struct {
    type: u16,
    value: []const u8,
};

pub const ErrorCode = struct {
    code: u16,
    reason: []const u8,
};

pub const Message = struct {
    wire: []const u8,
    class: MessageClass,
    method: Method,
    transaction_id: [transaction_id_length]u8,

    pub fn attributes(self: *const Message) AttributeIterator {
        return .{ .wire = self.wire };
    }

    pub fn find(self: *const Message, attribute_type: u16) StunError!?Attribute {
        var iterator = self.attributes();
        while (try iterator.next()) |attribute| {
            if (attribute.type == attribute_type) return attribute;
        }
        return null;
    }

    pub fn has(self: *const Message, attribute_type: u16) StunError!bool {
        return (try self.find(attribute_type)) != null;
    }

    pub fn count(self: *const Message, attribute_type: u16) StunError!usize {
        var iterator = self.attributes();
        var result: usize = 0;
        while (try iterator.next()) |attribute| {
            if (attribute.type == attribute_type) result += 1;
        }
        return result;
    }

    /// Validates a FINGERPRINT attribute and requires it to be final.
    pub fn validateFingerprint(self: *const Message) StunError!void {
        const fingerprint = (try self.find(attribute_fingerprint)) orelse
            return error.InvalidFingerprint;
        if (fingerprint.value.len != 4) return error.InvalidAttribute;
        const value_offset = valueOffset(self.wire, fingerprint.value);
        if (value_offset < 4) return error.InvalidAttribute;
        const attribute_offset = value_offset - 4;
        if (attribute_offset < header_length) return error.InvalidAttribute;
        const declared_length = std.mem.readInt(u16, self.wire[2..4], .big);
        if (attribute_offset + 4 + fingerprint.value.len != header_length + declared_length) {
            return error.InvalidFingerprint;
        }
        const crc_input: []const u8 = self.wire[0..attribute_offset];
        var crc = std.hash.Crc32.init();
        crc.update(crc_input);
        const calculated = crc.final() ^ fingerprint_xor;
        const stored = std.mem.readInt(u32, fingerprint.value[0..4], .big);
        if (calculated != stored) return error.InvalidFingerprint;
    }

    pub fn validateMessageIntegrity(self: *const Message, key: []const u8) StunError!void {
        if (key.len == 0) return error.InvalidAttribute;
        const integrity = (try self.find(attribute_message_integrity)) orelse
            return error.InvalidAttribute;
        if (integrity.value.len != 20) return error.InvalidAttribute;
        const value_offset = valueOffset(self.wire, integrity.value);
        if (value_offset < 4) return error.InvalidAttribute;
        const attribute_offset = value_offset - 4;
        if (attribute_offset < header_length or
            self.wire.len - value_offset < 20) return error.InvalidAttribute;
        const after = self.wire[value_offset + 20 ..];
        if (after.len != 0) {
            if (after.len != 8 or
                std.mem.readInt(u16, after[0..2], .big) != attribute_fingerprint or
                std.mem.readInt(u16, after[2..4], .big) != 4) return error.InvalidAttribute;
        }
        var hmac = std.crypto.auth.hmac.HmacSha1.init(key);
        hmac.update(self.wire[0..2]);
        const adjusted_length: u16 = @intCast(attribute_offset - header_length + 24);
        var adjusted_header: [2]u8 = undefined;
        std.mem.writeInt(u16, &adjusted_header, adjusted_length, .big);
        hmac.update(&adjusted_header);
        hmac.update(self.wire[4..attribute_offset]);
        var calculated: [20]u8 = undefined;
        hmac.final(&calculated);
        if (!std.crypto.timing_safe.eql([20]u8, calculated, integrity.value[0..20].*)) {
            return error.InvalidMessageIntegrity;
        }
    }

    fn valueOffset(wire: []const u8, value: []const u8) usize {
        const wire_start = @intFromPtr(wire.ptr);
        const value_start = @intFromPtr(value.ptr);
        if (value_start < wire_start or value_start - wire_start > wire.len) return 0;
        return value_start - wire_start;
    }
};

pub const AttributeIterator = struct {
    wire: []const u8,
    cursor: usize = header_length,

    pub fn next(self: *AttributeIterator) StunError!?Attribute {
        if (self.cursor == self.wire.len) return null;
        if (self.cursor > self.wire.len or self.wire.len < self.cursor + 4) return error.Truncated;
        const attribute_type = std.mem.readInt(u16, self.wire[self.cursor..][0..2], .big);
        const length = std.mem.readInt(u16, self.wire[self.cursor + 2 ..][0..2], .big);
        const padded_length = (@as(usize, length) + 3) & ~@as(usize, 3);
        const total = 4 + padded_length;
        if (self.wire.len < self.cursor + total) return error.Truncated;
        const value = self.wire[self.cursor + 4 ..][0..length];
        self.cursor += total;
        return .{ .type = attribute_type, .value = value };
    }
};

pub fn encodeMessageType(class: MessageClass, method: Method) u16 {
    const raw_method: u16 = @backingInt(method);
    const raw_class: u16 = @backingInt(class);
    const encoded_method = (raw_method & 0x000F) |
        ((raw_method & 0x0070) << 1) |
        ((raw_method & 0x0F80) << 2);
    const encoded_class = ((raw_class & 0x0001) << 4) |
        ((raw_class & 0x0002) << 7);
    return encoded_method | encoded_class;
}

pub fn parseExact(input: []const u8) StunError!Message {
    const parsed = try parsePrefix(input);
    const declared_length = std.mem.readInt(u16, input[2..4], .big);
    if (input.len != header_length + declared_length) return error.TrailingData;
    return parsed;
}

pub fn parsePrefix(input: []const u8) StunError!Message {
    if (input.len < header_length) return error.Truncated;
    if (input.len > max_message) return error.PacketTooLarge;
    if (!std.mem.eql(u8, input[4..8], &magic_cookie_bytes)) {
        return error.UnsupportedVersion;
    }
    const declared_length = std.mem.readInt(u16, input[2..4], .big);
    if (declared_length % 4 != 0 or input.len < header_length + declared_length) {
        return error.Truncated;
    }
    if (header_length + declared_length > max_message) return error.PacketTooLarge;
    const message_type = std.mem.readInt(u16, input[0..2], .big);
    const class_raw: u2 = @intCast(((message_type & 0x0010) >> 4) | ((message_type & 0x0100) >> 7));
    const method_raw: u12 = @intCast((message_type & 0x000F) |
        ((message_type >> 1) & 0x0070) |
        ((message_type >> 2) & 0x0F80));
    const message: Message = .{
        .wire = input[0 .. header_length + declared_length],
        .class = std.enums.fromInt(MessageClass, class_raw) orelse return error.ProtocolViolation,
        .method = try Method.fromRaw(method_raw),
        .transaction_id = input[8..20][0..12].*,
    };
    var iterator = message.attributes();
    while (try iterator.next()) |_| {}
    return message;
}

pub const Builder = struct {
    allocator: std.mem.Allocator,
    output: std.ArrayListUnmanaged(u8) = .empty,
    class: MessageClass,
    method: Method,
    transaction_id: [transaction_id_length]u8,
    finished: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        class: MessageClass,
        method: Method,
        transaction_id: [transaction_id_length]u8,
    ) StunError!Builder {
        const zero_transaction: [transaction_id_length]u8 = @splat(0);
        if (std.mem.eql(u8, &transaction_id, &zero_transaction)) return error.InvalidTransaction;
        var builder: Builder = .{
            .allocator = allocator,
            .class = class,
            .method = method,
            .transaction_id = transaction_id,
        };
        errdefer builder.output.deinit(allocator);
        builder.output.appendSlice(allocator, &.{ 0, 0, 0, 0 }) catch |err|
            return mapAllocator(err);
        std.mem.writeInt(u16, builder.output.items[0..2], encodeMessageType(class, method), .big);
        builder.output.appendSlice(allocator, &magic_cookie_bytes) catch |err|
            return mapAllocator(err);
        builder.output.appendSlice(allocator, &transaction_id) catch |err|
            return mapAllocator(err);
        return builder;
    }

    pub fn deinit(self: *Builder) void {
        self.output.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn addAttribute(self: *Builder, attribute_type: u16, value: []const u8) StunError!void {
        if (self.finished) return error.InvalidState;
        if (value.len > max_message) return error.PacketTooLarge;
        if (self.output.items.len + 8 + value.len > max_message) return error.PacketTooLarge;
        var header: [4]u8 = undefined;
        header[0] = @truncate(attribute_type >> 8);
        header[1] = @truncate(attribute_type);
        header[2] = @truncate(@as(u32, @intCast(value.len)) >> 8);
        header[3] = @truncate(@as(u32, @intCast(value.len)));
        self.output.appendSlice(self.allocator, &header) catch |err| return mapAllocator(err);
        self.output.appendSlice(self.allocator, value) catch |err| return mapAllocator(err);
        const padding = (4 - (value.len % 4)) % 4;
        self.output.appendNTimes(self.allocator, 0, padding) catch |err| return mapAllocator(err);
    }

    pub fn addText(self: *Builder, attribute_type: u16, text: []const u8) StunError!void {
        if (text.len == 0) return error.InvalidAttribute;
        try self.addAttribute(attribute_type, text);
    }

    pub fn addAddress(self: *Builder, attribute_type: u16, endpoint: Endpoint) StunError!void {
        var value: [20]u8 = @splat(0);
        value[1] = @backingInt(endpoint.address.family());
        std.mem.writeInt(u16, value[2..4], endpoint.port, .big);
        switch (endpoint.address) {
            .ipv4 => |bytes| @memcpy(value[4..8], &bytes),
            .ipv6 => |bytes| @memcpy(value[4..20], &bytes),
        }
        try self.addAttribute(attribute_type, value[0 .. endpoint.address.byteLength() + 4]);
    }

    pub fn addXorAddress(
        self: *Builder,
        attribute_type: u16,
        endpoint: Endpoint,
    ) StunError!void {
        var value: [20]u8 = @splat(0);
        value[1] = @backingInt(endpoint.address.family());
        const xor_port = endpoint.port ^ @as(u16, @truncate(magic_cookie >> 16));
        std.mem.writeInt(u16, value[2..4], xor_port, .big);
        switch (endpoint.address) {
            .ipv4 => |bytes| {
                for (bytes, 0..) |byte, index| {
                    value[4 + index] = byte ^ magic_cookie_bytes[index];
                }
            },
            .ipv6 => |bytes| {
                for (bytes, 0..) |byte, index| {
                    const mask = if (index < magic_cookie_bytes.len)
                        magic_cookie_bytes[index]
                    else
                        self.transaction_id[index - magic_cookie_bytes.len];
                    value[4 + index] = byte ^ mask;
                }
            },
        }
        try self.addAttribute(attribute_type, value[0 .. endpoint.address.byteLength() + 4]);
    }

    pub fn addErrorCode(self: *Builder, code: u16, reason: []const u8) StunError!void {
        if (code < 300 or code > 699 or reason.len == 0 or reason.len > 127) {
            return error.InvalidErrorCode;
        }
        var value: [4 + 127]u8 = @splat(0);
        value[2] = @truncate(code / 100);
        value[3] = @truncate(code % 100);
        @memcpy(value[4..][0..reason.len], reason);
        try self.addAttribute(attribute_error_code, value[0 .. 4 + reason.len]);
    }

    pub fn addUnknownAttributes(self: *Builder, attribute_types: []const u16) StunError!void {
        if (attribute_types.len == 0) return error.InvalidAttribute;
        if (attribute_types.len > max_message / 4) return error.PacketTooLarge;
        var value: [max_message / 4 * 2]u8 = undefined;
        for (attribute_types, 0..) |attribute_type, index| {
            std.mem.writeInt(u16, value[index * 2 ..][0..2], attribute_type, .big);
        }
        try self.addAttribute(attribute_unknown_attributes, value[0 .. attribute_types.len * 2]);
    }

    pub fn addFingerprint(self: *Builder) StunError!void {
        if (self.finished) return error.InvalidState;
        if (self.hasAttribute(attribute_fingerprint)) return error.InvalidAttribute;
        const message_length: u16 = @intCast(self.output.items.len - header_length + 8);
        std.mem.writeInt(u16, self.output.items[2..4], message_length, .big);
        const crc = std.hash.Crc32.hash(self.output.items) ^ fingerprint_xor;
        var value: [4]u8 = undefined;
        std.mem.writeInt(u32, &value, crc, .big);
        try self.addAttribute(attribute_fingerprint, &value);
    }

    pub fn addMessageIntegrity(self: *Builder, key: []const u8) StunError!void {
        if (self.finished or key.len == 0) return error.InvalidAttribute;
        if (self.hasAttribute(attribute_message_integrity) or
            self.hasAttribute(attribute_fingerprint))
        {
            return error.InvalidAttribute;
        }
        if (self.output.items.len + 24 > max_message) return error.PacketTooLarge;
        const adjusted_length: u16 = @intCast(self.output.items.len - header_length + 24);
        std.mem.writeInt(u16, self.output.items[2..4], adjusted_length, .big);
        var digest: [20]u8 = undefined;
        std.crypto.auth.hmac.HmacSha1.create(&digest, self.output.items, key);
        var header: [4]u8 = undefined;
        header[0] = @truncate(attribute_message_integrity >> 8);
        header[1] = @truncate(attribute_message_integrity);
        header[2] = 0;
        header[3] = 20;
        self.output.appendSlice(self.allocator, &header) catch |err| return mapAllocator(err);
        self.output.appendSlice(self.allocator, &digest) catch |err| return mapAllocator(err);
    }

    pub fn hasAttribute(self: *const Builder, attribute_type: u16) bool {
        var cursor: usize = header_length;
        while (cursor + 4 <= self.output.items.len) {
            const current_type = std.mem.readInt(u16, self.output.items[cursor..][0..2], .big);
            const length = std.mem.readInt(u16, self.output.items[cursor + 2 ..][0..2], .big);
            const padded = (@as(usize, length) + 3) & ~@as(usize, 3);
            if (current_type == attribute_type) return true;
            cursor += 4 + padded;
        }
        return false;
    }

    pub fn finish(self: *Builder) (StunError || std.mem.Allocator.Error)![]u8 {
        if (self.finished) return error.InvalidState;
        const message_length: u16 = @intCast(self.output.items.len - header_length);
        std.mem.writeInt(
            u16,
            self.output.items[0..2],
            encodeMessageType(self.class, self.method),
            .big,
        );
        std.mem.writeInt(u16, self.output.items[2..4], message_length, .big);
        self.finished = true;
        return self.output.toOwnedSlice(self.allocator) catch |err| return mapAllocator(err);
    }
};

pub fn parseMappedAddress(value: []const u8) StunError!Endpoint {
    const zero_transaction: [12]u8 = @splat(0);
    return parseAddress(value, false, &zero_transaction);
}

pub fn parseXorMappedAddress(
    value: []const u8,
    transaction_id: [transaction_id_length]u8,
) StunError!Endpoint {
    return parseAddress(value, true, &transaction_id);
}

pub fn parseErrorCode(value: []const u8) StunError!ErrorCode {
    if (value.len < 4 or value.len > 4 + 127) return error.InvalidErrorCode;
    if (value[0] != 0 or value[1] != 0) return error.InvalidErrorCode;
    const error_class = value[2];
    const error_number = value[3];
    if (error_class < 3 or error_class > 6 or error_number > 99) {
        return error.InvalidErrorCode;
    }
    return .{
        .code = @as(u16, error_class) * 100 + error_number,
        .reason = value[4..],
    };
}

fn parseAddress(value: []const u8, xor: bool, transaction_id: *const [12]u8) StunError!Endpoint {
    if (value.len != 8 and value.len != 20) return error.InvalidAddress;
    const family_raw = value[1];
    const family = std.enums.fromInt(AddressFamily, family_raw) orelse return error.InvalidAddress;
    const expected: usize = if (family == .ipv4) 8 else 20;
    if (value.len != expected) return error.InvalidAddress;
    if (value[0] != 0) return error.InvalidAddress;
    const xor_port = std.mem.readInt(u16, value[2..4], .big);
    const port = if (xor) xor_port ^ @as(u16, @truncate(magic_cookie >> 16)) else xor_port;
    switch (family) {
        .ipv4 => {
            var bytes: [4]u8 = value[4..8].*;
            if (xor) {
                for (&bytes, 0..) |*byte, index| {
                    byte.* ^= magic_cookie_bytes[index];
                }
            }
            return .{ .address = .{ .ipv4 = bytes }, .port = port };
        },
        .ipv6 => {
            var bytes: [16]u8 = value[4..20].*;
            if (xor) {
                for (&bytes, 0..) |*byte, index| {
                    const mask = if (index < magic_cookie_bytes.len)
                        magic_cookie_bytes[index]
                    else
                        transaction_id[index - magic_cookie_bytes.len];
                    byte.* ^= mask;
                }
            }
            return .{ .address = .{ .ipv6 = bytes }, .port = port };
        },
    }
}

fn mapAllocator(err: std.mem.Allocator.Error) StunError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
    };
}
