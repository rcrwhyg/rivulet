//! Deployment draft codec for
//! `draft-holmer-rmcat-transport-wide-cc-extensions-01` (RTPFB FMT=15).
//! This is not RFC 8888; use `rtcp.ccfb` for the standardized CCFB format.

const std = @import("std");

pub const Error = error{
    ProtocolViolation,
    PacketTooLarge,
    OutOfMemory,
};

pub const rtpfb = 205;
pub const fmt = 15;
pub const max_statuses = 8_192;
pub const max_packet_bytes = 1_500;
pub const symbol_not_received: u2 = 0;
pub const symbol_small_delta: u2 = 1;
pub const symbol_large_delta: u2 = 2;
pub const reference_time_units_per_millisecond = 16;
const reference_time_modulus: u32 = 1 << 24;
const reference_time_sign_bit: u32 = 1 << 23;

pub const Header = struct {
    sender_ssrc: u32,
    media_ssrc: u32 = 0,
    base_sequence: u16,
    reference_time: i32,
    feedback_packet_count: u8,
};

pub const Summary = struct {
    sender_ssrc: u32,
    media_ssrc: u32,
    base_sequence: u16,
    status_count: u16,
    reference_time: i32,
    feedback_packet_count: u8,
    received_count: usize,
    missing_count: usize,
    chunk_count: usize,
};

/// Maps a monotonic adapter clock into TWCC's signed 24-bit reference-time
/// field, whose units are 64 microseconds.
pub fn referenceTimeFromMonotonicUs(now_us: u64) i32 {
    const units = now_us / 64;
    const wrapped: u32 = @truncate(units);
    const unsigned = wrapped % reference_time_modulus;
    return if ((unsigned & reference_time_sign_bit) != 0)
        @bitCast(unsigned | 0xff000000)
    else
        @bitCast(unsigned);
}

pub fn encode(
    allocator: std.mem.Allocator,
    header: Header,
    statuses: []const u2,
) Error![]u8 {
    if (statuses.len == 0 or statuses.len > max_statuses or statuses.len > std.math.maxInt(u16)) {
        return error.PacketTooLarge;
    }
    if (header.reference_time < -0x800000 or header.reference_time > 0x7fffff) {
        return error.ProtocolViolation;
    }
    var chunks: std.ArrayListUnmanaged(u16) = .empty;
    defer chunks.deinit(allocator);
    var index: usize = 0;
    while (index < statuses.len) {
        const symbol = statuses[index];
        var run: usize = 1;
        while (index + run < statuses.len and statuses[index + run] == symbol and run < 0x0fff) {
            run += 1;
        }
        if (run >= 2) {
            try chunks.append(allocator, (@as(u16, symbol) << 12) | @as(u16, @intCast(run)));
            index += run;
            continue;
        }
        const remaining = statuses.len - index;
        const one_bit_count = @min(remaining, 13);
        var all_one_bit = true;
        for (statuses[index..][0..one_bit_count]) |candidate| {
            if (candidate > symbol_small_delta) {
                all_one_bit = false;
                break;
            }
        }
        if (all_one_bit) {
            var word: u16 = 0x4000;
            for (0..one_bit_count) |bit| {
                if (statuses[index + bit] == symbol_small_delta) {
                    word |= @as(u16, 1) << @intCast(12 - bit);
                }
            }
            try chunks.append(allocator, word);
            index += one_bit_count;
        } else {
            const count = @min(remaining, 6);
            var word: u16 = 0x6000;
            for (0..count) |item| {
                word |= @as(u16, statuses[index + item]) << @intCast(11 - item * 2);
            }
            try chunks.append(allocator, word);
            index += count;
        }
    }
    if (chunks.items.len % 2 != 0) try chunks.append(allocator, 0);
    const total_length = 20 + chunks.items.len * 2;
    if (total_length > max_packet_bytes) return error.PacketTooLarge;
    const output = allocator.alloc(u8, total_length) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    output[0] = 0x80 | fmt;
    output[1] = rtpfb;
    std.mem.writeInt(u16, output[2..4], @intCast(total_length / 4 - 1), .big);
    std.mem.writeInt(u32, output[4..8], header.sender_ssrc, .big);
    std.mem.writeInt(u32, output[8..12], header.media_ssrc, .big);
    std.mem.writeInt(u16, output[12..14], header.base_sequence, .big);
    std.mem.writeInt(u16, output[14..16], @intCast(statuses.len), .big);
    const reference: u32 = @bitCast(header.reference_time);
    output[16] = @truncate(reference >> 16);
    output[17] = @truncate(reference >> 8);
    output[18] = @truncate(reference);
    output[19] = header.feedback_packet_count;
    for (chunks.items, 0..) |chunk, chunk_index| {
        std.mem.writeInt(u16, output[20 + chunk_index * 2 ..][0..2], chunk, .big);
    }
    return output;
}

pub fn parse(input: []const u8) Error!Summary {
    if (input.len < 20 or input.len % 4 != 0) return error.ProtocolViolation;
    if ((input[0] >> 6) != 2 or (input[0] & 0x1f) != fmt or input[1] != rtpfb) {
        return error.ProtocolViolation;
    }
    const length = (@as(usize, std.mem.readInt(u16, input[2..4], .big)) + 1) * 4;
    if (length != input.len) return error.ProtocolViolation;
    const status_count = std.mem.readInt(u16, input[14..16], .big);
    if (status_count == 0 or @as(usize, status_count) > max_statuses) return error.PacketTooLarge;
    const reference_u32 = (@as(u32, input[16]) << 16) |
        (@as(u32, input[17]) << 8) | input[18];
    var reference = reference_u32;
    if ((reference & 0x800000) != 0) reference |= 0xff000000;
    var remaining: usize = status_count;
    var cursor: usize = 20;
    var received: usize = 0;
    var missing: usize = 0;
    var chunk_count: usize = 0;
    while (remaining > 0) {
        if (cursor + 2 > input.len) return error.ProtocolViolation;
        const chunk = std.mem.readInt(u16, input[cursor..][0..2], .big);
        cursor += 2;
        chunk_count += 1;
        const kind = chunk >> 14;
        if (kind == 0) {
            const run: usize = chunk & 0x0fff;
            if (run == 0 or run > remaining) return error.ProtocolViolation;
            const symbol: u2 = @truncate((chunk >> 12) & 0x03);
            if (symbol == symbol_not_received) missing += run else received += run;
            remaining -= run;
        } else if (kind == 1) {
            const two_bit = (chunk & 0x2000) != 0;
            const capacity: usize = if (two_bit) 6 else 13;
            const count = @min(remaining, capacity);
            for (0..count) |index| {
                const symbol: u2 = if (two_bit)
                    @truncate((chunk >> @intCast(11 - index * 2)) & 0x03)
                else
                    @truncate((chunk >> @intCast(12 - index)) & 0x01);
                if (symbol == symbol_not_received) missing += 1 else received += 1;
            }
            remaining -= count;
        } else {
            return error.ProtocolViolation;
        }
    }
    return .{
        .sender_ssrc = std.mem.readInt(u32, input[4..8], .big),
        .media_ssrc = std.mem.readInt(u32, input[8..12], .big),
        .base_sequence = std.mem.readInt(u16, input[12..14], .big),
        .status_count = status_count,
        .reference_time = @bitCast(reference),
        .feedback_packet_count = input[19],
        .received_count = received,
        .missing_count = missing,
        .chunk_count = chunk_count,
    };
}

test "TWCC feedback encodes run-length and status-vector chunks" {
    const allocator = std.testing.allocator;
    const statuses = [_]u2{
        symbol_small_delta,  symbol_small_delta,
        symbol_not_received, symbol_small_delta,
        symbol_large_delta,  symbol_large_delta,
        symbol_large_delta,
    };
    const wire = try encode(allocator, .{
        .sender_ssrc = 1,
        .base_sequence = 100,
        .reference_time = 42,
        .feedback_packet_count = 3,
    }, &statuses);
    defer allocator.free(wire);
    const parsed = try parse(wire);
    try std.testing.expectEqual(@as(u16, 7), parsed.status_count);
    try std.testing.expectEqual(@as(usize, 6), parsed.received_count);
    try std.testing.expectEqual(@as(usize, 1), parsed.missing_count);
    try std.testing.expectEqual(@as(i32, 42), parsed.reference_time);
    try std.testing.expectEqual(@as(u16, 100), parsed.base_sequence);
}

test "TWCC feedback rejects truncated and malformed chunks" {
    const allocator = std.testing.allocator;
    const statuses = [_]u2{ symbol_small_delta, symbol_not_received };
    const wire = try encode(allocator, .{
        .sender_ssrc = 1,
        .base_sequence = 0,
        .reference_time = 0,
        .feedback_packet_count = 0,
    }, &statuses);
    defer allocator.free(wire);
    try std.testing.expectError(error.ProtocolViolation, parse(wire[0 .. wire.len - 2]));
    wire[14] = 0;
    wire[15] = 0;
    try std.testing.expectError(error.PacketTooLarge, parse(wire));
}

test "TWCC reference time wraps as signed 24-bit 64us units" {
    try std.testing.expectEqual(@as(i32, 42), referenceTimeFromMonotonicUs(42 * 64));
    try std.testing.expectEqual(@as(i32, -1), referenceTimeFromMonotonicUs(
        (reference_time_modulus - 1) * 64,
    ));
    try std.testing.expectEqual(@as(i32, 0), referenceTimeFromMonotonicUs(
        reference_time_modulus * 64,
    ));
}
