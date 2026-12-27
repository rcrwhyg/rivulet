const std = @import("std");
const core = @import("rivulet-core");

pub const packet_size = 188;
pub const null_pid: u16 = 0x1fff;

pub const TsError = error{
    ProtocolViolation,
    Truncated,
    TrailingData,
    UnsupportedPacketSize,
    UnsupportedTable,
    UnsupportedStreamId,
    CrcMismatch,
    TooManyPrograms,
    TooManyStreams,
    OutOfMemory,
};

pub const max_programs = 256;
pub const max_streams = 512;
pub const max_pes_payload = 256 * 1024;

pub const AdaptationFieldControl = enum(u2) {
    reserved = 0,
    payload_only = 1,
    adaptation_only = 2,
    adaptation_then_payload = 3,
};

pub const AdaptationField = struct {
    discontinuity: bool,
    random_access: bool,
    elementary_stream_priority: bool,
    pcr_flag: bool,
    opcr_flag: bool,
    splicing_flag: bool,
    private_data_flag: bool,
    extension_flag: bool,
    pcr_base: u33,
    pcr_extension: u9,
    payload: []const u8,
};

pub const PacketHeader = struct {
    transport_error: bool,
    payload_unit_start: bool,
    transport_priority: bool,
    pid: u16,
    scrambling: u2,
    adaptation_field_control: AdaptationFieldControl,
    continuity_counter: u4,
    adaptation_field: ?AdaptationField,
    payload: []const u8,
};

pub const Packet = struct {
    header: PacketHeader,
    bytes: []const u8,
};

pub const ProgramEntry = struct {
    program_number: u16,
    pid: u16,
};

pub const Pat = struct {
    transport_stream_id: u16,
    version: u5,
    current_next: bool,
    section_number: u8,
    last_section_number: u8,
    programs: []ProgramEntry,

    pub fn deinit(self: *Pat, allocator: std.mem.Allocator) void {
        allocator.free(self.programs);
        self.* = undefined;
    }
};

pub const StreamType = enum(u8) {
    h264 = 0x1b,
    h265 = 0x24,
    aac_adts = 0x0f,
    aac_latm = 0x11,
    private_data = 0x06,
    unknown = 0xff,

    pub fn fromRaw(raw: u8) StreamType {
        return std.enums.fromInt(StreamType, raw) orelse .unknown;
    }
};

pub const ElementaryStream = struct {
    stream_type_raw: u8,
    stream_type: StreamType,
    pid: u16,
    info: []const u8,
};

pub const Pmt = struct {
    program_number: u16,
    version: u5,
    current_next: bool,
    section_number: u8,
    last_section_number: u8,
    pcr_pid: u16,
    program_info: []const u8,
    streams: []ElementaryStream,

    pub fn deinit(self: *Pmt, allocator: std.mem.Allocator) void {
        allocator.free(self.streams);
        self.* = undefined;
    }
};

pub const Timestamps = struct {
    pts: u64,
    dts: ?u64,
};

pub const Pes = struct {
    stream_id: u8,
    data_length: u16,
    timestamps: ?Timestamps,
    data: []const u8,
};

fn validateCrc(bytes: []const u8) TsError!void {
    if (bytes.len < 4) return error.Truncated;
    const body = bytes[0 .. bytes.len - 4];
    const stored = std.mem.readInt(u32, bytes[bytes.len - 4 ..][0..4], .big);
    var crc: u32 = 0xffffffff;
    for (body) |byte| {
        crc ^= @as(u32, byte) << 24;
        for (0..8) |_| {
            crc = if ((crc & 0x80000000) != 0)
                (crc << 1) ^ 0x04c11db7
            else
                crc << 1;
        }
    }
    if (crc != stored) return error.CrcMismatch;
}

fn appendCrc(output: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) std.mem.Allocator.Error!void {
    var crc: u32 = 0xffffffff;
    for (output.items) |byte| {
        crc ^= @as(u32, byte) << 24;
        for (0..8) |_| {
            crc = if ((crc & 0x80000000) != 0)
                (crc << 1) ^ 0x04c11db7
            else
                crc << 1;
        }
    }
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, crc, .big);
    try output.appendSlice(allocator, &bytes);
}

pub fn parsePacket(input: []const u8) TsError!Packet {
    if (input.len != packet_size) return error.UnsupportedPacketSize;
    if (input[0] != 0x47) return error.ProtocolViolation;
    const transport_error = (input[1] & 0x80) != 0;
    if (transport_error) return error.ProtocolViolation;
    const payload_unit_start = (input[1] & 0x40) != 0;
    const transport_priority = (input[1] & 0x20) != 0;
    const pid = (@as(u16, input[1] & 0x1f) << 8) | input[2];
    const scrambling: u2 = @intCast((input[3] >> 6) & 0x03);
    const af_control_raw: u2 = @intCast((input[3] >> 4) & 0x03);
    const af_control: AdaptationFieldControl = std.enums.fromInt(AdaptationFieldControl, af_control_raw) orelse
        return error.ProtocolViolation;
    const continuity_counter: u4 = @truncate(input[3] & 0x0f);

    var cursor: usize = 4;
    var adaptation_field: ?AdaptationField = null;
    if (af_control == .adaptation_only or af_control == .adaptation_then_payload) {
        if (input.len <= cursor) return error.Truncated;
        const length: usize = input[cursor];
        cursor += 1;
        if (input.len < cursor + length) return error.Truncated;
        const field = input[cursor..][0..length];
        if (length == 0) {
            adaptation_field = .{
                .discontinuity = false,
                .random_access = false,
                .elementary_stream_priority = false,
                .pcr_flag = false,
                .opcr_flag = false,
                .splicing_flag = false,
                .private_data_flag = false,
                .extension_flag = false,
                .pcr_base = 0,
                .pcr_extension = 0,
                .payload = &.{},
            };
        } else {
            const flags = field[0];
            var pcr_base: u33 = 0;
            var pcr_ext: u9 = 0;
            var data_cursor: usize = 1;
            const pcr_flag = (flags & 0x10) != 0;
            if (pcr_flag) {
                if (field.len < data_cursor + 6) return error.ProtocolViolation;
                const base_high: u33 = field[data_cursor];
                const base_low: u33 = (@as(u33, field[data_cursor + 1]) << 8) | field[data_cursor + 2];
                pcr_base = (@as(u33, base_high) << 16) | base_low;
                const reserved: u9 = @intCast(field[data_cursor + 3] >> 7);
                _ = reserved;
                const ext_high: u9 = @intCast(field[data_cursor + 3] & 0x01);
                const ext_low: u9 = @intCast(field[data_cursor + 4]);
                pcr_ext = (@as(u9, ext_high) << 8) | ext_low;
                data_cursor += 6;
            }
            adaptation_field = .{
                .discontinuity = (flags & 0x80) != 0,
                .random_access = (flags & 0x40) != 0,
                .elementary_stream_priority = (flags & 0x20) != 0,
                .pcr_flag = pcr_flag,
                .opcr_flag = (flags & 0x08) != 0,
                .splicing_flag = (flags & 0x04) != 0,
                .private_data_flag = (flags & 0x02) != 0,
                .extension_flag = (flags & 0x01) != 0,
                .pcr_base = pcr_base,
                .pcr_extension = pcr_ext,
                .payload = field[data_cursor..],
            };
        }
        cursor += length;
    }

    const payload: []const u8 = if (af_control == .adaptation_only)
        &.{}
    else
        input[cursor..];
    return .{
        .header = .{
            .transport_error = transport_error,
            .payload_unit_start = payload_unit_start,
            .transport_priority = transport_priority,
            .pid = pid,
            .scrambling = scrambling,
            .adaptation_field_control = af_control,
            .continuity_counter = continuity_counter,
            .adaptation_field = adaptation_field,
            .payload = payload,
        },
        .bytes = input,
    };
}

pub fn parsePackets(input: []const u8, allocator: std.mem.Allocator) (TsError || std.mem.Allocator.Error)![]Packet {
    if (input.len == 0 or input.len % packet_size != 0) return error.UnsupportedPacketSize;
    var packets: std.ArrayListUnmanaged(Packet) = .empty;
    errdefer packets.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < input.len) : (cursor += packet_size) {
        try packets.append(allocator, try parsePacket(input[cursor..][0..packet_size]));
    }
    return packets.toOwnedSlice(allocator);
}

fn parseSection(input: []const u8) TsError![]const u8 {
    if (input.len == 0) return error.ProtocolViolation;
    const pointer_field: usize = input[0];
    cursor: {
        if (input.len < 1 + pointer_field) return error.Truncated;
        break :cursor;
    }
    const cursor = 1 + pointer_field;
    if (input.len < cursor + 3) return error.Truncated;
    const section_length: usize = (@as(usize, input[cursor + 1] & 0x0f) << 8) | input[cursor + 2];
    if (input.len < cursor + 3 + section_length) return error.Truncated;
    const section = input[cursor..][0 .. 3 + section_length];
    try validateCrc(section);
    return section[3 .. section.len - 4];
}

pub fn parsePat(allocator: std.mem.Allocator, input: []const u8) (TsError || std.mem.Allocator.Error)!Pat {
    const packet = try parsePacket(input);
    if (packet.header.pid != 0) return error.ProtocolViolation;
    if (!packet.header.payload_unit_start) return error.ProtocolViolation;
    const body = try parseSection(packet.header.payload);
    if (body.len < 9) return error.Truncated;
    const transport_stream_id = std.mem.readInt(u16, body[0..2], .big);
    const version: u5 = @intCast((body[2] >> 1) & 0x1f);
    const current_next = (body[2] & 0x01) != 0;
    const section_number = body[3];
    const last_section_number = body[4];
    const payload_length = body.len - 5;
    if (payload_length % 4 != 0) return error.ProtocolViolation;
    const count = payload_length / 4;
    if (count == 0 or count > max_programs) return error.TooManyPrograms;
    const programs = try allocator.alloc(ProgramEntry, count);
    errdefer allocator.free(programs);
    for (0..count) |index| {
        const offset = 5 + index * 4;
        programs[index] = .{
            .program_number = std.mem.readInt(u16, body[offset..][0..2], .big),
            .pid = (@as(u16, body[offset + 2] & 0x1f) << 8) | body[offset + 3],
        };
    }
    return .{
        .transport_stream_id = transport_stream_id,
        .version = version,
        .current_next = current_next,
        .section_number = section_number,
        .last_section_number = last_section_number,
        .programs = programs[0..count],
    };
}

pub fn parsePmt(allocator: std.mem.Allocator, input: []const u8) (TsError || std.mem.Allocator.Error)!Pmt {
    const packet = try parsePacket(input);
    if (!packet.header.payload_unit_start) return error.ProtocolViolation;
    const body = try parseSection(packet.header.payload);
    if (body.len < 9) return error.Truncated;
    const program_number = std.mem.readInt(u16, body[0..2], .big);
    const version: u5 = @intCast((body[2] >> 1) & 0x1f);
    const current_next = (body[2] & 0x01) != 0;
    const section_number = body[3];
    const last_section_number = body[4];
    const pcr_pid = (@as(u16, body[5] & 0x1f) << 8) | body[6];
    const program_info_length: usize = (@as(usize, body[7] & 0x0f) << 8) | body[8];
    var cursor: usize = 9;
    if (body.len < cursor + program_info_length) return error.Truncated;
    const program_info = body[cursor..][0..program_info_length];
    cursor += program_info_length;
    const stream_payload = body.len - cursor;
    if (stream_payload % 5 != 0) return error.ProtocolViolation;
    const count = stream_payload / 5;
    if (count == 0 or count > max_streams) return error.TooManyStreams;
    const streams = try allocator.alloc(ElementaryStream, count);
    errdefer allocator.free(streams);
    for (0..count) |index| {
        const offset = cursor + index * 5;
        streams[index] = .{
            .stream_type_raw = body[offset],
            .stream_type = StreamType.fromRaw(body[offset]),
            .pid = (@as(u16, body[offset + 1] & 0x1f) << 8) | body[offset + 2],
            .info = body[offset + 3 ..][0..2],
        };
    }
    return .{
        .program_number = program_number,
        .version = version,
        .current_next = current_next,
        .section_number = section_number,
        .last_section_number = last_section_number,
        .pcr_pid = pcr_pid,
        .program_info = program_info,
        .streams = streams,
    };
}

pub fn buildPat(allocator: std.mem.Allocator, transport_stream_id: u16, programs: []const ProgramEntry) (TsError || std.mem.Allocator.Error)![]u8 {
    if (programs.len == 0 or programs.len > max_programs) return error.TooManyPrograms;
    var section: std.ArrayListUnmanaged(u8) = .empty;
    defer section.deinit(allocator);
    try section.append(allocator, 0x00); // table_id
    try section.append(allocator, 0xb0); // syntax + reserved + length high placeholder
    try section.append(allocator, 0x0d);
    try appendU16(&section, transport_stream_id, allocator);
    try section.append(allocator, 0xc1); // version 0, current next
    try section.append(allocator, 0);
    try section.append(allocator, 0);
    for (programs) |program| {
        try appendU16(&section, program.program_number, allocator);
        const pid_high: u8 = 0xe0 | @as(u8, @intCast(program.pid >> 8 & 0x1f));
        try section.append(allocator, pid_high);
        try section.append(allocator, @truncate(program.pid));
    }
    const length: u16 = @intCast(section.items.len - 3 + 4);
    section.items[1] = 0xb0 | @as(u8, @intCast(length >> 8 & 0x0f));
    section.items[2] = @truncate(length);
    try appendCrc(&section, allocator);

    var packet: [packet_size]u8 = @splat(0xff);
    packet[0] = 0x47;
    packet[1] = 0x40;
    packet[2] = 0;
    packet[3] = 0x10; // payload only, continuity 0
    packet[4] = 0;
    if (section.items.len > packet_size - 5) return error.TooManyPrograms;
    @memcpy(packet[5..][0..section.items.len], section.items);
    return allocator.dupe(u8, &packet);
}

pub fn buildPmt(
    allocator: std.mem.Allocator,
    pmt_pid: u16,
    program_number: u16,
    pcr_pid: u16,
    streams: []const ElementaryStream,
) (TsError || std.mem.Allocator.Error)![]u8 {
    if (streams.len == 0 or streams.len > max_streams) return error.TooManyStreams;
    if (pmt_pid < 0x20 or pmt_pid > 0x1ffe) return error.ProtocolViolation;
    var section: std.ArrayListUnmanaged(u8) = .empty;
    defer section.deinit(allocator);
    try section.append(allocator, 0x02);
    try section.append(allocator, 0xb0);
    try section.append(allocator, 0x00);
    try appendU16(&section, program_number, allocator);
    try section.append(allocator, 0xc1);
    try section.append(allocator, 0);
    try section.append(allocator, 0);
    const pcr_high: u8 = 0xe0 | @as(u8, @intCast(pcr_pid >> 8 & 0x1f));
    try section.append(allocator, pcr_high);
    try section.append(allocator, @truncate(pcr_pid));
    try section.append(allocator, 0xf0);
    try section.append(allocator, 0);
    for (streams) |stream| {
        try section.append(allocator, stream.stream_type_raw);
        const pid_high: u8 = 0xe0 | @as(u8, @intCast(stream.pid >> 8 & 0x1f));
        try section.append(allocator, pid_high);
        try section.append(allocator, @truncate(stream.pid));
        try section.append(allocator, 0xf0);
        try section.append(allocator, 0);
    }
    const length: u16 = @intCast(section.items.len - 3 + 4);
    section.items[1] = 0xb0 | @as(u8, @intCast(length >> 8 & 0x0f));
    section.items[2] = @truncate(length);
    try appendCrc(&section, allocator);

    var packet: [packet_size]u8 = @splat(0xff);
    packet[0] = 0x47;
    packet[1] = 0x40 | @as(u8, @intCast(pmt_pid >> 8 & 0x1f));
    packet[2] = @truncate(pmt_pid);
    packet[3] = 0x11;
    packet[4] = 0;
    if (section.items.len > packet_size - 5) return error.TooManyStreams;
    @memcpy(packet[5..][0..section.items.len], section.items);
    return allocator.dupe(u8, &packet);
}

pub fn buildPesPacket(
    allocator: std.mem.Allocator,
    stream_id: u8,
    timestamps: ?Timestamps,
    data: []const u8,
) (TsError || std.mem.Allocator.Error)![]u8 {
    if (data.len > max_pes_payload) return error.ProtocolViolation;
    var header_data: std.ArrayListUnmanaged(u8) = .empty;
    defer header_data.deinit(allocator);
    var first_flags: u8 = 0x80; // PTS only
    if (timestamps) |value| {
        try appendPts(allocator, &header_data, 0x20, value.pts);
        if (value.dts) |dts| {
            first_flags = 0xc0;
            try appendPts(allocator, &header_data, 0x30, dts);
        }
    } else {
        first_flags = 0;
    }
    var second_flags: u8 = 0x80; // marker
    if ((first_flags & 0xc0) != 0) second_flags |= 0x80;
    const header_data_length: u8 = @intCast(header_data.items.len);
    if (3 + @as(usize, header_data_length) + data.len > std.math.maxInt(u16)) return error.ProtocolViolation;
    const payload_length: u16 = @intCast(3 + @as(usize, header_data_length) + data.len);

    var output: std.ArrayListUnmanaged(u8) = .empty;
    errdefer output.deinit(allocator);
    try output.appendSlice(allocator, &.{ 0, 0, 1 });
    try output.append(allocator, stream_id);
    try output.append(allocator, @truncate(payload_length >> 8));
    try output.append(allocator, @truncate(payload_length));
    try output.append(allocator, first_flags);
    try output.append(allocator, second_flags);
    try output.append(allocator, header_data_length);
    try output.appendSlice(allocator, header_data.items);
    try output.appendSlice(allocator, data);
    return output.toOwnedSlice(allocator);
}

pub fn parsePes(input: []const u8) TsError!Pes {
    if (input.len < 9) return error.Truncated;
    if (!std.mem.eql(u8, input[0..3], &.{ 0, 0, 1 })) return error.ProtocolViolation;
    const stream_id = input[3];
    const data_length = (@as(u16, input[4]) << 8) | input[5];
    if (input.len < 6 + data_length) return error.Truncated;
    if (input.len != 6 + data_length) return error.TrailingData;
    const stream_class = stream_id & 0xf0;
    if (stream_id == 0xbc or stream_id == 0xbe or stream_class == 0xf0) {
        return .{
            .stream_id = stream_id,
            .data_length = data_length,
            .timestamps = null,
            .data = input[6..],
        };
    }
    const flags = input[6];
    const header_length: usize = input[8];
    if (input.len < 9 + header_length) return error.Truncated;
    var timestamps: ?Timestamps = null;
    var cursor: usize = 9;
    if ((flags & 0x80) != 0) {
        if (header_length < 5) return error.ProtocolViolation;
        const pts = try decodePts(input[cursor..][0..5]);
        cursor += 5;
        if ((flags & 0x40) != 0) {
            if (header_length < 10) return error.ProtocolViolation;
            const dts = try decodePts(input[cursor..][0..5]);
            cursor += 5;
            timestamps = .{ .pts = pts, .dts = dts };
        } else {
            timestamps = .{ .pts = pts, .dts = null };
        }
    }
    const payload_start = 9 + header_length;
    const data_end = 6 + data_length;
    if (payload_start > input.len or data_end > input.len or data_end < payload_start) return error.Truncated;
    return .{
        .stream_id = stream_id,
        .data_length = data_length,
        .timestamps = timestamps,
        .data = input[payload_start..data_end],
    };
}

fn decodePts(bytes: *const [5]u8) TsError!u64 {
    return ((@as(u64, bytes[0] & 0x0e) << 29) |
        (@as(u64, bytes[1]) << 22) |
        (@as(u64, bytes[2] & 0xfe) << 14) |
        (@as(u64, bytes[3]) << 7) |
        (bytes[4] >> 1));
}

fn appendPts(allocator: std.mem.Allocator, output: *std.ArrayListUnmanaged(u8), prefix: u8, value: u64) std.mem.Allocator.Error!void {
    _ = prefix;
    try output.append(allocator, 0x20 | @as(u8, @intCast((value >> 29) & 0x0e)));
    try output.append(allocator, @truncate((value >> 22) & 0xff));
    try output.append(allocator, 0x01 | @as(u8, @intCast((value >> 14) & 0x7f)));
    try output.append(allocator, @truncate((value >> 7) & 0xff));
    try output.append(allocator, 0x01 | @as(u8, @intCast((value & 0x7f) << 1)));
}

fn appendU16(output: *std.ArrayListUnmanaged(u8), value: u16, allocator: std.mem.Allocator) std.mem.Allocator.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try output.appendSlice(allocator, &bytes);
}

test "MPEG-TS parser validates a 188-byte packet" {
    var packet: [packet_size]u8 = @splat(0xff);
    packet[0] = 0x47;
    packet[1] = 0x41;
    packet[2] = 0x00;
    packet[3] = 0x10;
    const parsed = try parsePacket(&packet);
    try std.testing.expect(parsed.header.payload_unit_start);
    try std.testing.expectEqual(@as(u16, 0x100), parsed.header.pid);
    try std.testing.expectEqual(AdaptationFieldControl.payload_only, parsed.header.adaptation_field_control);
    try std.testing.expectEqual(@as(usize, 184), parsed.header.payload.len);
}

test "MPEG-TS PAT and PMT round trips" {
    const programs = [_]ProgramEntry{.{ .program_number = 1, .pid = 0x100 }};
    const pat_wire = try buildPat(std.testing.allocator, 1, &programs);
    defer std.testing.allocator.free(pat_wire);
    var pat = try parsePat(std.testing.allocator, pat_wire);
    defer pat.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 1), pat.transport_stream_id);
    try std.testing.expectEqual(@as(usize, 1), pat.programs.len);
    try std.testing.expectEqual(@as(u16, 0x100), pat.programs[0].pid);

    const streams = [_]ElementaryStream{
        .{ .stream_type_raw = 0x1b, .stream_type = .h264, .pid = 0x101, .info = &.{ 0xf0, 0 } },
    };
    const pmt_wire = try buildPmt(std.testing.allocator, 0x100, 1, 0x100, &streams);
    defer std.testing.allocator.free(pmt_wire);
    try std.testing.expectEqual(@as(u16, 0x100), (try parsePacket(pmt_wire)).header.pid);
    var pmt = try parsePmt(std.testing.allocator, pmt_wire);
    defer pmt.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 1), pmt.program_number);
    try std.testing.expectEqual(@as(u16, 0x100), pmt.pcr_pid);
    try std.testing.expectEqual(@as(usize, 1), pmt.streams.len);
    try std.testing.expectEqual(StreamType.h264, pmt.streams[0].stream_type);
    try std.testing.expectEqual(@as(u16, 0x101), pmt.streams[0].pid);
}

test "MPEG-TS PES PTS round trips and rejects malformed packets" {
    const data = "opaque-pes";
    const wire = try buildPesPacket(std.testing.allocator, 0xe0, .{ .pts = 90_000, .dts = 89_550 }, data);
    defer std.testing.allocator.free(wire);
    const pes = try parsePes(wire);
    try std.testing.expectEqual(@as(u8, 0xe0), pes.stream_id);
    const timestamps = pes.timestamps.?;
    try std.testing.expectEqual(@as(u64, 90_000), timestamps.pts);
    try std.testing.expectEqual(@as(u64, 89_550), timestamps.dts.?);
    try std.testing.expectEqualSlices(u8, data, pes.data);
    try std.testing.expectError(error.Truncated, parsePes(&.{ 0, 0, 1, 0xe0 }));
}
