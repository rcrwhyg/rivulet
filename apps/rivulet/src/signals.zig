const std = @import("std");
const builtin = @import("builtin");

var signal_shutdown = std.atomic.Value(bool).init(false);

pub fn shutdownRequested() bool {
    return signal_shutdown.load(.acquire);
}

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    signal_shutdown.store(true, .release);
}

pub fn installShutdownHandlers() void {
    if (builtin.os.tag == .windows) return;
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.TERM, &action, null);
}
