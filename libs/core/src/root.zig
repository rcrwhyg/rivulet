const std = @import("std");

pub const version = "0.1.0-phase1";

/// A StableId is a 128-bit identifier intended for long-lived public resources.
/// It is deliberately independent of allocator addresses, process-local enum
/// values, and protocol session identifiers.
pub const StableId = struct {
    high: u64,
    low: u64,

    pub const zero: StableId = .{ .high = 0, .low = 0 };

    pub fn generate(random: std.Random) StableId {
        var bytes: [16]u8 = undefined;
        random.bytes(&bytes);
        // RFC 4122 version 4 formatting without representing it as a UUID type.
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return .{
            .high = std.mem.readInt(u64, bytes[0..8], .big),
            .low = std.mem.readInt(u64, bytes[8..16], .big),
        };
    }

    pub fn isZero(self: StableId) bool {
        return self.high == 0 and self.low == 0;
    }

    pub fn eql(self: StableId, other: StableId) bool {
        return self.high == other.high and self.low == other.low;
    }

    pub fn order(self: StableId, other: StableId) std.math.Order {
        if (self.high != other.high) return std.math.order(self.high, other.high);
        return std.math.order(self.low, other.low);
    }

    pub fn format(
        self: StableId,
        writer: *std.Io.Writer,
    ) std.Io.Writer.Error!void {
        var bytes: [16]u8 = undefined;
        std.mem.writeInt(u64, bytes[0..8], self.high, .big);
        std.mem.writeInt(u64, bytes[8..16], self.low, .big);
        for (bytes, 0..) |byte, index| {
            if (index == 4 or index == 6 or index == 8 or index == 10) try writer.writeByte('-');
            try writer.print("{x:0>2}", .{byte});
        }
    }

    /// Parses the exact canonical 8-4-4-4-12 form produced by `format`.
    pub fn parseCanonical(text: []const u8) error{ InvalidArgument, InvalidCharacter }!StableId {
        if (text.len != 36) return error.InvalidArgument;
        const hyphens = [_]usize{ 8, 13, 18, 23 };
        for (hyphens) |index| {
            if (text[index] != '-') return error.InvalidCharacter;
        }
        var bytes: [16]u8 = undefined;
        var text_index: usize = 0;
        for (&bytes) |*byte| {
            if (std.mem.indexOfScalar(usize, &hyphens, text_index) != null) text_index += 1;
            const high = std.fmt.charToDigit(text[text_index], 16) catch return error.InvalidCharacter;
            const low = std.fmt.charToDigit(text[text_index + 1], 16) catch return error.InvalidCharacter;
            byte.* = (high << 4) | low;
            text_index += 2;
        }
        return .{
            .high = std.mem.readInt(u64, bytes[0..8], .big),
            .low = std.mem.readInt(u64, bytes[8..16], .big),
        };
    }
};

pub const Error = error{
    InvalidState,
    InvalidArgument,
    OutOfCapacity,
    UnsupportedProtocol,
    UnsupportedCodec,
    PolicyDenied,
    StreamNotFound,
    TrackNotFound,
    ConsumerNotFound,
    SessionNotFound,
    DeadlineExceeded,
    Discontinuity,
    OutOfMemory,
};

test "stable ids are random and formatted canonically" {
    var prng = std.Random.DefaultPrng.init(0x726976756c6574); // "rivulet"
    const id = StableId.generate(prng.random());
    try std.testing.expect(!id.isZero());
    try std.testing.expect(!id.eql(StableId.zero));

    var buffer: [36]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try id.format(&writer);
    try std.testing.expectEqual(@as(usize, 36), writer.end);
    try std.testing.expectEqual(charAt(buffer[14]), '4');
    try std.testing.expect(charAt(buffer[19]) == '8' or charAt(buffer[19]) == '9' or
        charAt(buffer[19]) == 'a' or charAt(buffer[19]) == 'b');
}

test "stable id canonical parsing round-trips" {
    const id = StableId{ .high = 0x0123456789abcdef, .low = 0xfedcba9876543210 };
    var buffer: [36]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try id.format(&writer);
    const parsed = try StableId.parseCanonical(writer.buffered());
    try std.testing.expect(id.eql(parsed));
    try std.testing.expectError(error.InvalidArgument, StableId.parseCanonical("not-a-stable-id"));
}

fn charAt(byte: u8) u8 {
    return byte;
}
