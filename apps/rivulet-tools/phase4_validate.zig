const std = @import("std");
const formats = @import("rivulet-formats");

const usage =
    \\Rivulet Phase 4 external fixture validator
    \\
    \\Usage:
    \\  rivulet-phase4-validate <media.mp4> <media.ts> <playlist.m3u8>
    \\
;

const max_mp4_bytes = 64 * 1024 * 1024;
const max_ts_bytes = 64 * 1024 * 1024;
const max_playlist_bytes = 1024 * 1024;

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.next();
    const mp4_path = args.next() orelse failUsage();
    const ts_path = args.next() orelse failUsage();
    const playlist_path = args.next() orelse failUsage();
    if (args.next() != null) failUsage();

    const mp4_wire = try readFixture(init, allocator, mp4_path, max_mp4_bytes);
    defer allocator.free(mp4_wire);
    var boxes = try formats.mp4.parseBoxes(mp4_wire, allocator, 0);
    defer boxes.deinit(allocator);
    if (boxes.boxes.len == 0) return error.NoContainers;
    if (boxes.find("ftyp") == null) return error.MissingFtyp;
    if (boxes.find("moov") == null) return error.MissingMoov;

    const ts_wire = try readFixture(init, allocator, ts_path, max_ts_bytes);
    defer allocator.free(ts_wire);
    const packets = try formats.mpeg_ts.parsePackets(ts_wire, allocator);
    defer allocator.free(packets);
    if (packets.len == 0) return error.NoTransportPackets;
    var pat: ?formats.mpeg_ts.Pat = null;
    defer if (pat) |*table| table.deinit(allocator);
    var pmt: ?formats.mpeg_ts.Pmt = null;
    defer if (pmt) |*table| table.deinit(allocator);
    var pes_count: usize = 0;
    for (packets) |packet| {
        if (packet.header.transport_error) continue;
        if (packet.header.pid == 0 and packet.header.payload_unit_start and pat == null) {
            const parsed = formats.mpeg_ts.parsePat(allocator, packet.bytes) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.InvalidPat,
            };
            pat = parsed;
        }
        const expected_pmt_pid = if (pat) |table|
            if (table.programs.len != 0) table.programs[0].pid else 0
        else
            0;
        if (packet.header.pid == expected_pmt_pid and packet.header.payload_unit_start and pmt == null) {
            const parsed = formats.mpeg_ts.parsePmt(allocator, packet.bytes) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.InvalidPmt,
            };
            pmt = parsed;
        }
        const payload = packet.header.payload;
        if (payload.len >= 3 and std.mem.eql(u8, payload[0..3], &.{ 0, 0, 1 })) {
            const pes = formats.mpeg_ts.parsePes(payload) catch continue;
            if (pes.data_length != 0) pes_count += 1;
        }
    }
    if (pat == null or pmt == null or pes_count == 0) return error.InvalidTransportStream;
    if (pat.?.programs.len == 0 or pmt.?.streams.len == 0) return error.InvalidTransportStream;

    const playlist_wire = try readFixture(init, allocator, playlist_path, max_playlist_bytes);
    defer allocator.free(playlist_wire);
    var playlist = formats.hls.MediaPlaylist.init(allocator, formats.hls.max_segments);
    defer playlist.deinit();
    try playlist.parse(playlist_wire);
    if (playlist.segments.items.len == 0 or !playlist.endlist) return error.InvalidHlsPlaylist;
    const rendered = try playlist.render(allocator);
    defer allocator.free(rendered);
    if (rendered.len == 0) return error.InvalidHlsPlaylist;

    std.debug.print(
        "phase4 fixture validation passed: mp4_boxes={d} ts_packets={d} pes={d} hls_segments={d}\n",
        .{ boxes.boxes.len, packets.len, pes_count, playlist.segments.items.len },
    );
}

fn readFixture(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    path: []const u8,
    maximum: usize,
) std.mem.Allocator.Error![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(maximum)) catch |err| {
        std.debug.print("cannot read fixture: {t}\n", .{err});
        std.process.exit(1);
    };
}

fn failUsage() noreturn {
    std.debug.print("{s}", .{usage});
    std.process.exit(2);
}
