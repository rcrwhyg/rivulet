const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const rtp = @import("rivulet_rtp");
const protocols = @import("rivulet-protocols");

const max_input_bytes = 16 * 1024 * 1024;
const rtp_payload_bytes = 1_200;

const usage =
    \\Rivulet Phase 6 GB28181 RTP/PS validator
    \\
    \\Usage:
    \\  rivulet-phase6-gb28181-validate <media.mpg> [video_stream_id]
    \\
    \\video_stream_id may be decimal or 0x-prefixed; default is 0xe0.
    \\
;

const Counter = struct {
    frames: usize = 0,
    bytes: usize = 0,
    keyframes: usize = 0,

    fn consumer(self: *Counter) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = onFrame,
            },
        };
    }

    fn accepts(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn onFrame(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *Counter = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.bytes += frame.bytes().len;
        if (frame.flags.keyframe) self.keyframes += 1;
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        init.gpa,
    );
    defer args.deinit();
    _ = args.next();
    const media_path = args.next() orelse failUsage();
    const stream_id: u8 = if (args.next()) |text|
        parseStreamId(text) catch failUsage()
    else
        0xe0;
    if (args.next() != null or stream_id < 0xe0 or stream_id > 0xef) {
        failUsage();
    }

    const wire = std.Io.Dir.cwd().readFileAlloc(
        init.io,
        media_path,
        allocator,
        .limited(max_input_bytes),
    ) catch |err| {
        std.debug.print("cannot read media file: {t}\n", .{err});
        std.process.exit(1);
    };
    defer allocator.free(wire);

    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var counter: Counter = .{};
    var consumer = counter.consumer();
    try producer.subscribe(&consumer);
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var bridge = try protocols.gb28181.MediaBridge.init(
        allocator,
        &producer,
        &tracks,
        .{ .video_stream_id = stream_id },
    );
    defer bridge.deinit();

    var offset: usize = 0;
    var sequence: u16 = 1;
    var published: usize = 0;
    var wallclock_ns: u64 = 0;
    while (offset < wire.len) {
        const end = @min(wire.len, offset + rtp_payload_bytes);
        const datagram = try rtp.encode(allocator, .{
            .marker = end == wire.len,
            .payload_type = 96,
            .sequence = sequence,
            .timestamp = 90_000,
            .ssrc = 0x12345678,
            .payload = wire[offset..end],
        });
        defer allocator.free(datagram);
        const outcome = try bridge.handleDatagram(datagram, wallclock_ns);
        published += outcome.published_video;
        offset = end;
        sequence +%= 1;
        wallclock_ns += 20 * std.time.ns_per_ms;
    }
    const finished = try bridge.finish(wallclock_ns);
    published += finished.published_video;

    if (published == 0 or
        counter.frames != published or
        counter.keyframes == 0 or
        counter.bytes == 0)
    {
        return error.InvalidMediaPath;
    }
    std.debug.print(
        "phase6 GB28181 media validation passed: pes={d} frames={d} " ++
            "keyframes={d} bytes={d}\n",
        .{
            bridge.stats.received_pes,
            counter.frames,
            counter.keyframes,
            counter.bytes,
        },
    );
}

fn parseStreamId(text: []const u8) !u8 {
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u8, text[2..], 16);
    }
    return std.fmt.parseInt(u8, text, 10);
}

fn failUsage() noreturn {
    std.debug.print("{s}", .{usage});
    std.process.exit(2);
}
