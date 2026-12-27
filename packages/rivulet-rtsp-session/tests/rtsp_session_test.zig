const std = @import("std");
const rtsp = @import("rivulet_rtsp");
const session_pkg = @import("rivulet_rtsp_session");

test "rivulet_rtsp_session describes a camera session" {
    const allocator = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x52545350);
    var core = session_pkg.SessionCore.init(
        allocator,
        prng.random(),
        "rtsp://rivulet.local/live",
    );
    defer core.deinit();

    const wire = try rtsp.message.renderRequest(
        allocator,
        .DESCRIBE,
        "/live/camera",
        1,
        null,
        null,
        null,
        "",
    );
    defer allocator.free(wire);
    var request = try rtsp.message.parseRequest(allocator, wire, 4096);
    defer request.deinit(allocator);
    var result = try core.handle(&request);
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), result.status);
    try std.testing.expectEqual(session_pkg.SessionState.described, result.state);
}
