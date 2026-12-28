//! Sans-I/O RTP/RTCP state controllers: bandwidth, RTCP scheduling, keyframe
//! requests and RTX suppression. Packet and feedback codecs live in
//! `rivulet_rtp` and `rivulet_rtcp`.

pub const bandwidth = @import("webrtc_bandwidth.zig");
pub const rtcp_schedule = @import("webrtc_rtcp_schedule.zig");
pub const keyframe = @import("webrtc_keyframe.zig");
pub const rtx_suppress = @import("webrtc_rtx_suppress.zig");

comptime {
    _ = bandwidth;
    _ = rtcp_schedule;
    _ = keyframe;
    _ = rtx_suppress;
}
