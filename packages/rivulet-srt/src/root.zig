//! Sans-I/O SRT protocol primitives: packet framing, handshakes, flow control,
//! TSBPD delivery, congestion control, RTT estimation and ACK frequency.

pub const framing = @import("srt.zig");
pub const crypto = @import("srt_crypto.zig");
pub const handshake = @import("srt_handshake.zig");
pub const flow = @import("srt_flow.zig");
pub const tsbpd = @import("srt_tsbpd.zig");
pub const congestion = @import("srt_congestion.zig");
pub const rtt = @import("srt_rtt.zig");
pub const ack_frequency = @import("srt_ack_frequency.zig");

comptime {
    _ = framing;
    _ = crypto;
    _ = handshake;
    _ = flow;
    _ = tsbpd;
    _ = congestion;
    _ = rtt;
    _ = ack_frequency;
}
