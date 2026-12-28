const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_core = @import("rivulet-core");
const rivulet_observability = @import("rivulet-observability");
const rivulet_protocols = @import("rivulet-protocols");
const rivulet_server = @import("rivulet-server");
const app = @import("app.zig");
const cli = @import("cli.zig");

comptime {
    _ = rivulet_protocols;
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        init.gpa,
    );
    defer args.deinit();

    switch (cli.parse(&args)) {
        .help => {
            std.debug.print("{s}", .{cli.usage});
            return;
        },
        .version => {
            std.debug.print("Rivulet Media Server {s}\n", .{rivulet_core.version});
            return;
        },
        .print_config_example => {
            std.debug.print("{s}\n", .{rivulet_config.example_json});
            return;
        },
        .run => |options| try runServer(options, init.io, allocator),
    }
}

fn runServer(
    options: cli.Options,
    io: std.Io,
    allocator: std.mem.Allocator,
) !void {
    if ((!options.serve and !options.serve_once) or options.config_path == null) {
        std.debug.print("{s}", .{cli.usage});
        if ((options.serve or options.serve_once) and options.config_path == null) {
            std.process.exit(2);
        }
        return;
    }

    const config_path = options.config_path.?;
    const config_text = std.Io.Dir.cwd().readFileAlloc(
        io,
        config_path,
        allocator,
        .limited(1024 * 1024),
    ) catch |err| {
        std.debug.print("cannot read config {s}: {t}\n", .{ config_path, err });
        std.process.exit(2);
    };
    defer allocator.free(config_text);

    var config = rivulet_config.parse(allocator, config_text) catch |err| {
        std.debug.print("invalid config {s}: {t}\n", .{ config_path, err });
        std.process.exit(2);
    };
    defer config.deinit();

    if (!config.control.enabled and
        !config.srt.enabled and
        !config.webrtc.enabled and
        !config.turn.enabled and
        !config.turn_server.enabled and
        !config.sip.enabled and
        !config.onvif.enabled)
    {
        std.debug.print(
            "control API, SRT, WebRTC, TURN, SIP and ONVIF services " ++
                "are all disabled\n",
            .{},
        );
        return;
    }
    if (options.serve_once and !config.control.enabled) {
        std.debug.print("--serve-once requires control.enabled\n", .{});
        std.process.exit(2);
    }

    var prng = std.Random.DefaultPrng.init(0x524956554c4554);
    var events = rivulet_observability.EventBus.init(
        allocator,
        config.limits.event_history,
        prng.random(),
    );
    defer events.deinit();
    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    var registry = rivulet_server.Registry.init(
        allocator,
        config.limits.max_streams,
        config.limits.max_sessions_per_stream,
        config.limits.max_tracks_per_stream,
        prng.random(),
        &events,
    );
    defer registry.deinit();

    var application: app.Application = undefined;
    try application.init(allocator, io, &config, &events, &metrics, &registry);
    defer application.deinit();

    if (options.serve_once) {
        const status = try application.serveOnce();
        std.debug.print("served request with status {d}; exiting\n", .{status});
        return;
    }
    try application.run();
}
