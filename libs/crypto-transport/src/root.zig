const std = @import("std");
const net = @import("rivulet-net");

pub const version = "0.5.0";
pub const srt_stream_id = @import("srt_stream_id.zig");
pub const srt_session = @import("srt_session.zig");
pub const srt_caller_session = @import("srt_caller_session.zig");
pub const srt_rendezvous_session = @import("srt_rendezvous_session.zig");
pub const webrtc_turn_icmp = @import("webrtc_turn_icmp.zig");
pub const webrtc_dtls_transport = @import("webrtc_dtls_transport.zig");
pub const webrtc_dcep = @import("webrtc_dcep.zig");
pub const webrtc_datachannel = @import("webrtc_datachannel.zig");
pub const webrtc_datachannel_transport = @import("webrtc_datachannel_transport.zig");
pub const webrtc_sctp = @import("webrtc_sctp.zig");
pub const webrtc_sctp_data = @import("webrtc_sctp_data.zig");
pub const webrtc_signaling = @import("webrtc_signaling.zig");
pub const webrtc_rtp = @import("webrtc_rtp.zig");
pub const webrtc_dtls_srtp = @import("webrtc_dtls_srtp.zig");
pub const webrtc_session = @import("webrtc_session.zig");

comptime {
    _ = srt_stream_id;
    _ = srt_session;
    _ = srt_caller_session;
    _ = srt_rendezvous_session;
    _ = webrtc_turn_icmp;
    _ = webrtc_dtls_transport;
    _ = webrtc_dcep;
    _ = webrtc_datachannel;
    _ = webrtc_datachannel_transport;
    _ = webrtc_sctp;
    _ = webrtc_sctp_data;
    _ = webrtc_signaling;
    _ = webrtc_rtp;
    _ = webrtc_dtls_srtp;
    _ = webrtc_session;
}

test {
    _ = @import("webrtc_transport_fuzz.zig");
    _ = @import("webrtc_stun_fuzz.zig");
    _ = @import("webrtc_turn_fuzz.zig");
    _ = @import("srt_fuzz.zig");
    _ = @import("srt_transport_fuzz.zig");
}

test "crypto transport exposes product transport modules" {
    try std.testing.expectEqualStrings("0.5.0", version);
    try std.testing.expect(srt_stream_id.ParsedStreamId != void);
    try std.testing.expect(webrtc_dtls_transport.WebRtcDtlsTransport != void);
    try std.testing.expect(webrtc_dcep.DcepManager != void);
    try std.testing.expect(webrtc_datachannel.DataChannelSession != void);
    try std.testing.expect(webrtc_datachannel_transport.WebRtcDataChannelTransport != void);
    try std.testing.expect(webrtc_turn_icmp.ParsedError != void);
    try std.testing.expect(webrtc_rtp.WebRtcRtpTransport != void);
    try std.testing.expect(webrtc_sctp.CommonHeader != void);
    try std.testing.expect(webrtc_sctp_data.SctpDataEndpoint != void);
    try std.testing.expectEqualStrings(net.version, "0.1.0");
}
