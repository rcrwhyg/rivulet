const std = @import("std");
const core = @import("rivulet-core");

pub const Mp4Error = error{
    ProtocolViolation,
    Truncated,
    TrailingData,
    BoxTooLarge,
    UnsupportedBoxSize,
    TooManyBoxes,
    InvalidTrack,
    OutOfMemory,
};

pub const max_boxes = 4096;
pub const max_box_size = 256 * 1024 * 1024;

pub const Box = struct {
    box_type: [4]u8,
    header_length: usize,
    total_length: usize,
    payload: []const u8,

    pub fn isType(self: *const Box, text: []const u8) bool {
        return std.mem.eql(u8, &self.box_type, text);
    }
};

pub const BoxList = struct {
    boxes: []Box,
    input: []const u8,

    pub fn deinit(self: *BoxList, allocator: std.mem.Allocator) void {
        allocator.free(self.boxes);
        self.* = undefined;
    }

    pub fn find(self: *const BoxList, box_type: *const [4]u8) ?*const Box {
        for (self.boxes) |*box| {
            if (box.isType(box_type)) return box;
        }
        return null;
    }
};

pub fn parseBoxes(input: []const u8, allocator: std.mem.Allocator, depth: u8) (Mp4Error || std.mem.Allocator.Error)!BoxList {
    if (depth >= 8) return error.ProtocolViolation;
    var boxes: std.ArrayListUnmanaged(Box) = .empty;
    errdefer boxes.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < input.len) {
        if (input.len - cursor < 8) return error.Truncated;
        const start = cursor;
        const raw_size = std.mem.readInt(u32, input[cursor..][0..4], .big);
        const box_type: [4]u8 = input[cursor + 4 ..][0..4].*;
        var header_length: usize = 8;
        var total_length: usize = raw_size;
        if (raw_size == 0) {
            total_length = input.len - cursor;
            if (total_length < header_length) return error.Truncated;
        } else if (raw_size == 1) {
            if (input.len - cursor < 16) return error.Truncated;
            const large_size = std.mem.readInt(u64, input[cursor + 8 ..][0..8], .big);
            if (large_size < 16 or large_size > max_box_size) return error.UnsupportedBoxSize;
            header_length = 16;
            total_length = @intCast(large_size);
        } else if (raw_size < 8 or raw_size > max_box_size) {
            return error.UnsupportedBoxSize;
        }
        if (raw_size == 0 and total_length > max_box_size) return error.UnsupportedBoxSize;
        if (total_length > input.len - cursor) return error.Truncated;
        try boxes.append(allocator, .{
            .box_type = box_type,
            .header_length = header_length,
            .total_length = total_length,
            .payload = input[cursor + header_length ..][0 .. total_length - header_length],
        });
        if (boxes.items.len > max_boxes) return error.TooManyBoxes;
        cursor += total_length;
        if (depth == 0 and cursor == start) return error.ProtocolViolation;
    }
    const owned = try boxes.toOwnedSlice(allocator);
    return .{ .boxes = owned, .input = input };
}

pub fn childBoxes(parent: Box, allocator: std.mem.Allocator) (Mp4Error || std.mem.Allocator.Error)!BoxList {
    return parseBoxes(parent.payload, allocator, 1);
}

pub fn encodeBox(
    allocator: std.mem.Allocator,
    box_type: *const [4]u8,
    payload: []const u8,
) (Mp4Error || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    const total = payload.len + 8;
    if (total <= std.math.maxInt(u32)) {
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeU32(writer, @intCast(total));
        try writer.writeAll(box_type);
        try writer.writeAll(payload);
        return output.toOwnedSlice();
    }
    if (total > max_box_size) return error.BoxTooLarge;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writeU32(writer, 1);
    try writeU64(writer, total);
    try writer.writeAll(box_type);
    try writer.writeAll(payload);
    return output.toOwnedSlice();
}

pub const TrackKind = enum(u8) {
    video,
    audio,

    pub fn handler(self: TrackKind) *const [4]u8 {
        return switch (self) {
            .video => "vide",
            .audio => "soun",
        };
    }

    pub fn sampleEntryType(self: TrackKind) *const [4]u8 {
        return switch (self) {
            .video => "avc1",
            .audio => "mp4a",
        };
    }
};

pub const TrackSpec = struct {
    track_id: u16,
    kind: TrackKind,
    timescale: u32,
    width: u16 = 0,
    height: u16 = 0,
    sample_entry: []const u8 = &.{},
};

pub const Fragment = struct {
    track_id: u16,
    base_decode_time: u64,
    sample_duration: u32,
    sample_flags: u32,
    sample_payload: []const u8,
};

fn appendBox(output: *std.Io.Writer, box_type: *const [4]u8, payload: []const u8) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writeU32(output, @intCast(payload.len + 8));
    try output.writeAll(box_type);
    try output.writeAll(payload);
}

fn appendFullBox(output: *std.Io.Writer, box_type: *const [4]u8, version: u8, flags: u24, payload: []const u8) (std.mem.Allocator.Error || error{WriteFailed})!void {
    const total = 8 + 4 + payload.len;
    try writeU32(output, @intCast(total));
    try output.writeAll(box_type);
    try output.writeByte(version);
    try output.writeByte(@truncate(flags >> 16));
    try output.writeByte(@truncate(flags >> 8));
    try output.writeByte(@truncate(flags));
    try output.writeAll(payload);
}

fn buildMvhd(allocator: std.mem.Allocator, timescale: u32, duration: u32) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writeU32(writer, 0); // creation
    try writeU32(writer, 0); // modification
    try writeU32(writer, timescale);
    try writeU32(writer, duration);
    try writeU32(writer, 0x00010000); // rate
    try writeU16(writer, 0x0100); // volume
    try writeU16(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0x00010000);
    try writeU32(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0x00010000);
    try writeU32(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0);
    try writeU32(writer, 0x40000000);
    for (0..6) |_| try writeU32(writer, 0);
    try writeU32(writer, 2);
    return try output.toOwnedSlice();
}

fn writeU32(writer: *std.Io.Writer, value: u32) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn writeU64(writer: *std.Io.Writer, value: u64) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn writeU16(writer: *std.Io.Writer, value: u16) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn appendTrack(allocator: std.mem.Allocator, output: *std.Io.Writer, spec: TrackSpec) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var trak: std.Io.Writer.Allocating = .init(allocator);
    errdefer trak.deinit();
    defer trak.deinit();
    const trak_writer = &trak.writer;

    var tkhd: std.Io.Writer.Allocating = .init(allocator);
    defer tkhd.deinit();
    const tkhd_writer = &tkhd.writer;
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, spec.track_id);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU16(tkhd_writer, 0);
    for (0..8) |_| try writeU32(tkhd_writer, 0);
    try writeU16(tkhd_writer, if (spec.kind == .video) 0 else 0x0100);
    try writeU16(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0x00010000);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0x00010000);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0);
    try writeU32(tkhd_writer, 0x40000000);
    try writeU32(tkhd_writer, @as(u32, spec.width) << 16);
    try writeU32(tkhd_writer, @as(u32, spec.height) << 16);
    try appendFullBox(trak_writer, "tkhd", 0, 3, tkhd.written());

    var mdhd: std.Io.Writer.Allocating = .init(allocator);
    defer mdhd.deinit();
    const mdhd_writer = &mdhd.writer;
    try writeU32(mdhd_writer, 0);
    try writeU32(mdhd_writer, 0);
    try writeU32(mdhd_writer, spec.timescale);
    try writeU32(mdhd_writer, 0);
    try writeU16(mdhd_writer, 0x55c4); // und
    try writeU16(mdhd_writer, 0);
    try appendFullBox(trak_writer, "mdhd", 0, 0, mdhd.written());

    var hdlr: std.Io.Writer.Allocating = .init(allocator);
    defer hdlr.deinit();
    const hdlr_writer = &hdlr.writer;
    try writeU32(hdlr_writer, 0);
    try hdlr_writer.writeAll(spec.kind.handler());
    for (0..3) |_| try writeU32(hdlr_writer, 0);
    try hdlr_writer.writeAll("Rivulet");
    try appendFullBox(trak_writer, "hdlr", 0, 0, hdlr.written());

    var stsd: std.Io.Writer.Allocating = .init(allocator);
    defer stsd.deinit();
    const stsd_writer = &stsd.writer;
    try writeU32(stsd_writer, 0);
    try writeU32(stsd_writer, 1);
    var sample_entry: std.Io.Writer.Allocating = .init(allocator);
    defer sample_entry.deinit();
    const sample_writer = &sample_entry.writer;
    for (0..6) |_| try sample_writer.writeByte(0);
    try writeU16(sample_writer, 1);
    if (spec.kind == .video) {
        try writeU16(sample_writer, 0);
        try writeU16(sample_writer, 0);
        for (0..3) |_| try writeU32(sample_writer, 0);
        try writeU16(sample_writer, spec.width);
        try writeU16(sample_writer, spec.height);
        try writeU32(sample_writer, 0x00480000);
        try writeU32(sample_writer, 0x00480000);
        try writeU32(sample_writer, 0);
        try writeU16(sample_writer, 1);
        try writeU32(sample_writer, 0);
        for (0..32) |_| try sample_writer.writeByte(0);
        try writeU16(sample_writer, 24);
        try writeU16(sample_writer, 0xffff);
    } else {
        try writeU16(sample_writer, 0);
        try writeU16(sample_writer, 0);
        try writeU32(sample_writer, 0);
        try writeU16(sample_writer, 2);
        try writeU16(sample_writer, 16);
        try writeU16(sample_writer, 0);
        try writeU16(sample_writer, 0);
        try writeU16(sample_writer, @truncate(spec.timescale));
        try writeU16(sample_writer, 0);
    }
    if (spec.sample_entry.len != 0) try sample_writer.writeAll(spec.sample_entry);
    try appendBox(sample_writer, spec.kind.sampleEntryType(), sample_entry.written());
    try appendBox(stsd_writer, spec.kind.sampleEntryType(), sample_entry.written());

    var stbl: std.Io.Writer.Allocating = .init(allocator);
    defer stbl.deinit();
    const stbl_writer = &stbl.writer;
    try appendBox(stbl_writer, "stsd", stsd.written());
    var minf: std.Io.Writer.Allocating = .init(allocator);
    defer minf.deinit();
    const minf_writer = &minf.writer;
    try appendBox(minf_writer, "stbl", stbl.written());
    var mdia: std.Io.Writer.Allocating = .init(allocator);
    defer mdia.deinit();
    const mdia_writer = &mdia.writer;
    try appendBox(mdia_writer, "minf", minf.written());
    try appendBox(trak_writer, "mdia", mdia.written());
    try appendBox(output, "trak", trak.written());
}

/// Builds a bounded CMAF init segment (`ftyp + moov`) for simple AVC/AAC tracks.
pub fn buildCmafInitSegment(allocator: std.mem.Allocator, tracks: []const TrackSpec) (Mp4Error || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (tracks.len == 0 or tracks.len > 16) return error.InvalidTrack;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try appendBox(writer, "ftyp", "isomiso5iso6mp41");
    const mvhd_payload = try buildMvhd(allocator, 90_000, 0);
    defer allocator.free(mvhd_payload);
    var moov: std.Io.Writer.Allocating = .init(allocator);
    defer moov.deinit();
    const moov_writer = &moov.writer;
    try appendFullBox(moov_writer, "mvhd", 0, 0, mvhd_payload);
    for (tracks) |spec| {
        if (spec.track_id == 0 or spec.timescale == 0) return error.InvalidTrack;
        try appendTrack(allocator, moov_writer, spec);
    }
    try appendBox(writer, "moov", moov.written());
    return try output.toOwnedSlice();
}

/// Builds a CMAF movie fragment (`styp + moof + mdat`) with one track run.
pub fn buildCmafFragment(allocator: std.mem.Allocator, fragment: Fragment) (Mp4Error || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (fragment.track_id == 0 or fragment.sample_duration == 0 or fragment.sample_payload.len == 0) return error.InvalidTrack;
    var moof: std.Io.Writer.Allocating = .init(allocator);
    defer moof.deinit();
    const moof_writer = &moof.writer;
    const sequence: u32 = @truncate(fragment.base_decode_time ^ fragment.sample_duration ^ @as(u64, fragment.track_id));
    const mfhd_payload: [4]u8 = std.mem.toBytes(sequence);
    try appendFullBox(moof_writer, "mfhd", 0, 0, &mfhd_payload);

    var traf: std.Io.Writer.Allocating = .init(allocator);
    defer traf.deinit();
    const traf_writer = &traf.writer;
    const tfhd_flags: u24 = 0x020000; // default-base-is-moof
    try appendFullBox(traf_writer, "tfhd", 0, tfhd_flags, &.{});
    const tfdt_payload: [8]u8 = std.mem.toBytes(fragment.base_decode_time);
    try appendFullBox(traf_writer, "tfdt", 1, 1, &tfdt_payload);
    var trun: std.Io.Writer.Allocating = .init(allocator);
    defer trun.deinit();
    const trun_writer = &trun.writer;
    try writeU32(trun_writer, 1);
    try writeU32(trun_writer, fragment.sample_duration);
    try writeU32(trun_writer, fragment.sample_flags);
    try appendFullBox(traf_writer, "trun", 0, 0x000001, trun.written());
    try appendBox(moof_writer, "traf", traf.written());

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try appendBox(writer, "styp", "msdhmsdn");
    try appendBox(writer, "moof", moof.written());
    try appendBox(writer, "mdat", fragment.sample_payload);
    return try output.toOwnedSlice();
}

test "MP4 writer round trips a box" {
    const wire = try encodeBox(std.testing.allocator, "moov", "parent-payload");
    defer std.testing.allocator.free(wire);
    var list = try parseBoxes(wire, std.testing.allocator, 0);
    defer list.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), list.boxes.len);
    try std.testing.expectEqualStrings("parent-payload", list.boxes[0].payload);
}

test "CMAF init segment contains ftyp, moov and tracks" {
    const tracks = [_]TrackSpec{
        .{ .track_id = 1, .kind = .video, .timescale = 90_000, .width = 640, .height = 360 },
        .{ .track_id = 2, .kind = .audio, .timescale = 48_000 },
    };
    const wire = try buildCmafInitSegment(std.testing.allocator, &tracks);
    defer std.testing.allocator.free(wire);
    var top = try parseBoxes(wire, std.testing.allocator, 0);
    defer top.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), top.boxes.len);
    const moov = top.find("moov").?;
    var children = try childBoxes(moov.*, std.testing.allocator);
    defer children.deinit(std.testing.allocator);
    try std.testing.expect(children.find("mvhd") != null);
    const trak = children.find("trak").?;
    var trak_children = try childBoxes(trak.*, std.testing.allocator);
    defer trak_children.deinit(std.testing.allocator);
    try std.testing.expect(trak_children.find("tkhd") != null);
    try std.testing.expect(trak_children.find("mdia") != null);
}

test "CMAF fragment contains styp, moof, traf and mdat" {
    const wire = try buildCmafFragment(std.testing.allocator, .{
        .track_id = 1,
        .base_decode_time = 9_000,
        .sample_duration = 3_000,
        .sample_flags = 0x02000000,
        .sample_payload = "sample-data",
    });
    defer std.testing.allocator.free(wire);
    var top = try parseBoxes(wire, std.testing.allocator, 0);
    defer top.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), top.boxes.len);
    try std.testing.expect(top.boxes[0].isType("styp"));
    const moof = top.find("moof").?;
    var children = try childBoxes(moof.*, std.testing.allocator);
    defer children.deinit(std.testing.allocator);
    const traf = children.find("traf").?;
    var traf_children = try childBoxes(traf.*, std.testing.allocator);
    defer traf_children.deinit(std.testing.allocator);
    try std.testing.expect(traf_children.find("tfhd") != null);
    try std.testing.expect(traf_children.find("tfdt") != null);
    try std.testing.expect(traf_children.find("trun") != null);
    try std.testing.expect(top.find("mdat") != null);
}
