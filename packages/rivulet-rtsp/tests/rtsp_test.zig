const std = @import("std");
const rtsp = @import("rivulet_rtsp");

test "rivulet_rtsp request and interleaved frame round trip" {
    const allocator = std.testing.allocator;
    const wire = try rtsp.message.renderRequest(
        allocator,
        .OPTIONS,
        "*",
        1,
        null,
        null,
        null,
        "",
    );
    defer allocator.free(wire);
    var request = try rtsp.message.parseRequest(allocator, wire, 1024);
    defer request.deinit(allocator);
    try std.testing.expectEqual(rtsp.message.Method.OPTIONS, request.method);
    try std.testing.expectEqual(@as(u32, 1), request.cseq());

    const rtp_payload = [_]u8{
        0x80, 0x60, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        'V',
    };
    const framed = try rtsp.interleaved.encode(allocator, 0, &rtp_payload);
    defer allocator.free(framed);
    var router = rtsp.interleaved.Router.init(allocator);
    defer router.deinit();
    try router.bindTransport(0, .video, 1, 96, 90_000);
    const routed = try router.route(
        try rtsp.interleaved.parseExact(framed),
    );
    try std.testing.expectEqual(@as(u16, 1), routed.sequence.?);
    try std.testing.expectEqualStrings("V", routed.payload);
}
