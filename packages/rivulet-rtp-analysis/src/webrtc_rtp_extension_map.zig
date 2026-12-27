const std = @import("std");
const extensions = @import("webrtc_rtp_extensions.zig");

pub const Error = extensions.Error || error{
    InvalidConfig,
};

pub const Config = struct {
    profile: u16 = extensions.one_byte_profile,
    mid_id: ?u8 = null,
    mid: []const u8 = "",
    abs_send_time_id: ?u8 = null,
    transport_wide_cc_id: ?u8 = null,
    initial_transport_sequence: u16 = 0,

    pub fn validate(self: *const Config) Error!void {
        if (self.profile != extensions.one_byte_profile) return error.InvalidConfig;
        if (self.mid_id == null and self.abs_send_time_id == null and
            self.transport_wide_cc_id == null) return error.InvalidConfig;
        if (self.mid_id) |id| {
            if (id == 0 or id > extensions.max_one_byte_id or
                self.mid.len == 0 or self.mid.len > 16)
            {
                return error.InvalidConfig;
            }
        }
        if (self.abs_send_time_id) |id| {
            if (id == 0 or id > extensions.max_one_byte_id) return error.InvalidConfig;
        }
        if (self.transport_wide_cc_id) |id| {
            if (id == 0 or id > extensions.max_one_byte_id) return error.InvalidConfig;
        }
        if (self.mid_id != null and self.abs_send_time_id != null and
            self.mid_id.? == self.abs_send_time_id.?) return error.InvalidConfig;
        if (self.mid_id != null and self.transport_wide_cc_id != null and
            self.mid_id.? == self.transport_wide_cc_id.?) return error.InvalidConfig;
        if (self.abs_send_time_id != null and self.transport_wide_cc_id != null and
            self.abs_send_time_id.? == self.transport_wide_cc_id.?) return error.InvalidConfig;
    }
};

pub const Builder = struct {
    config: Config,
    next_transport_sequence: u16,

    pub fn init(config: Config) Error!Builder {
        try config.validate();
        return .{
            .config = config,
            .next_transport_sequence = config.initial_transport_sequence,
        };
    }

    pub fn build(
        self: *Builder,
        allocator: std.mem.Allocator,
        wallclock_ns: u64,
    ) Error![]u8 {
        var elements: [3]extensions.Element = undefined;
        var count: usize = 0;
        if (self.config.mid_id) |id| {
            elements[count] = .{ .id = id, .data = self.config.mid };
            count += 1;
        }
        var abs_send_time: [3]u8 = undefined;
        if (self.config.abs_send_time_id) |id| {
            writeAbsSendTime(&abs_send_time, wallclock_ns);
            elements[count] = .{ .id = id, .data = &abs_send_time };
            count += 1;
        }
        var transport_sequence: [2]u8 = undefined;
        if (self.config.transport_wide_cc_id) |id| {
            std.mem.writeInt(u16, &transport_sequence, self.next_transport_sequence, .big);
            elements[count] = .{ .id = id, .data = &transport_sequence };
            count += 1;
            self.next_transport_sequence +%= 1;
        }
        return extensions.encodeOneByte(allocator, elements[0..count]);
    }
};

fn writeAbsSendTime(output: *[3]u8, wallclock_ns: u64) void {
    const seconds: u32 = @intCast((wallclock_ns / std.time.ns_per_s) & 0x3f);
    const nanoseconds: u64 = wallclock_ns % std.time.ns_per_s;
    const fraction: u32 = @intCast((nanoseconds << 18) / std.time.ns_per_s);
    const value = (seconds << 18) | fraction;
    output[0] = @truncate(value >> 16);
    output[1] = @truncate(value >> 8);
    output[2] = @truncate(value);
}

test "RTP extension map builds MID, abs-send-time and transport sequence" {
    const allocator = std.testing.allocator;
    var builder = try Builder.init(.{
        .mid_id = 1,
        .mid = "video-0",
        .abs_send_time_id = 2,
        .transport_wide_cc_id = 3,
        .initial_transport_sequence = 65535,
    });
    const first = try builder.build(allocator, 1_500_000_000);
    defer allocator.free(first);
    try std.testing.expectEqualStrings("video-0", (try extensions.findOneByte(first, 1)).?);
    const absolute = (try extensions.findOneByte(first, 2)).?;
    try std.testing.expectEqual(@as(usize, 3), absolute.len);
    const transport = (try extensions.findOneByte(first, 3)).?;
    try std.testing.expectEqual(@as(u16, 65535), std.mem.readInt(u16, transport[0..2], .big));

    const second = try builder.build(allocator, 1_500_000_000);
    defer allocator.free(second);
    const next_transport = (try extensions.findOneByte(second, 3)).?;
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, next_transport[0..2], .big));
}

test "RTP extension map rejects duplicate and invalid IDs" {
    try std.testing.expectError(error.InvalidConfig, Builder.init(.{
        .mid_id = 1,
        .mid = "x",
        .abs_send_time_id = 1,
    }));
    try std.testing.expectError(error.InvalidConfig, Builder.init(.{
        .mid_id = 15,
        .mid = "x",
    }));
    try std.testing.expectError(error.InvalidConfig, Builder.init(.{}));
}
