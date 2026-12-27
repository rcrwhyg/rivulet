const std = @import("std");

pub const MethodKind = enum {
    register,
    invite,
    ack,
    bye,
    cancel,
    options,
    message,
    extension,
};

pub fn kind(method: []const u8) MethodKind {
    if (std.mem.eql(u8, method, "REGISTER")) return .register;
    if (std.mem.eql(u8, method, "INVITE")) return .invite;
    if (std.mem.eql(u8, method, "ACK")) return .ack;
    if (std.mem.eql(u8, method, "BYE")) return .bye;
    if (std.mem.eql(u8, method, "CANCEL")) return .cancel;
    if (std.mem.eql(u8, method, "OPTIONS")) return .options;
    if (std.mem.eql(u8, method, "MESSAGE")) return .message;
    return .extension;
}

/// RFC 3261 Section 25 token grammar.
pub fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |character| {
        if (std.ascii.isAlphanumeric(character)) continue;
        switch (character) {
            '-', '.', '!', '%', '*', '_', '+', '`', '\'', '~' => {},
            else => return false,
        }
    }
    return true;
}

test "SIP methods are case-sensitive and extension tokens remain usable" {
    try std.testing.expectEqual(MethodKind.register, kind("REGISTER"));
    try std.testing.expectEqual(MethodKind.invite, kind("INVITE"));
    try std.testing.expectEqual(MethodKind.message, kind("MESSAGE"));
    try std.testing.expectEqual(MethodKind.extension, kind("invite"));
    try std.testing.expectEqual(MethodKind.extension, kind("CUSTOM"));
    try std.testing.expect(isToken("X-CUSTOM_1"));
    try std.testing.expect(!isToken("INVITE "));
    try std.testing.expect(!isToken(""));
}
