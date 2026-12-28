const std = @import("std");
const rivulet_core = @import("rivulet-core");
const rivulet_server = @import("rivulet-server");

test "rivulet CLI exposes current module versions" {
    try std.testing.expectEqualStrings("0.1.0", rivulet_core.version);
    try std.testing.expectEqualStrings("0.2.0", rivulet_server.version);
}

comptime {
    _ = @import("cli.zig");
    _ = @import("clock.zig");
    _ = @import("metrics_history.zig");
    _ = @import("services/srt.zig");
    _ = @import("tests/turn.zig");
    _ = @import("tests/webrtc_turn.zig");
    _ = @import("tests/webrtc_offer.zig");
    _ = @import("tests/webrtc_media.zig");
}
