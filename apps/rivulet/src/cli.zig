const std = @import("std");

pub const usage =
    \\Rivulet Media Server
    \\
    \\Usage:
    \\  rivulet --version
    \\  rivulet --print-config-example
    \\  rivulet --config <path> --serve
    \\  rivulet --config <path> --serve-once
    \\
    \\The runner can enable Control API v0, an SRT UDP listener, WebRTC
    \\WHIP/WHEP over UDP, an external TURN UDP client and a TURN UDP relay
    \\server through the "srt", "webrtc", "turn", "turn_server", "sip" and
    \\"onvif" sections. SIP supports optional UDP and TCP listeners. The
    \\"gb28181" section enables bounded device signaling when "sip" is also
    \\enabled. The "onvif" section enables bounded Profile S SOAP and
    \\WS-Discovery listeners.
    \\WebRTC HTTP signaling requires control.enabled=true.
    \\--serve-once is deterministic for lifecycle tests; --serve accepts sequential
    \\connections and polls SIGINT/SIGTERM. Set control.allow_shutdown to expose a
    \\token-protected POST /v0/shutdown endpoint.
    \\
;

pub const Options = struct {
    config_path: ?[]const u8 = null,
    serve: bool = false,
    serve_once: bool = false,
};

pub const Command = union(enum) {
    help,
    version,
    print_config_example,
    run: Options,
};

pub fn parse(args: *std.process.Args.Iterator) Command {
    var options: Options = .{};
    while (args.next()) |argument| {
        if (std.mem.eql(u8, argument, "--help") or
            std.mem.eql(u8, argument, "-h"))
        {
            return .help;
        }
        if (std.mem.eql(u8, argument, "--version")) {
            return .version;
        }
        if (std.mem.eql(u8, argument, "--print-config-example")) {
            return .print_config_example;
        }
        if (std.mem.eql(u8, argument, "--config")) {
            options.config_path = null;
            continue;
        }
        if (std.mem.eql(u8, argument, "--serve-once")) {
            options.serve_once = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--serve")) {
            options.serve = true;
            continue;
        }
        if (options.config_path == null and
            argument.len > 0 and
            argument[0] != '-')
        {
            options.config_path = argument;
            continue;
        }
        std.debug.print(
            "unknown or misplaced argument: {s}\n\n{s}",
            .{ argument, usage },
        );
        std.process.exit(2);
    }
    return .{ .run = options };
}
