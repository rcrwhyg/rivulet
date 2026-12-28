const std = @import("std");

pub const length = 32;

pub const Fingerprint = struct {
    bytes: [length]u8,

    pub fn eql(self: Fingerprint, other: Fingerprint) bool {
        return std.crypto.timing_safe.eql([length]u8, self.bytes, other.bytes);
    }
};
