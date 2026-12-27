const std = @import("std");
const srtp = @import("rivulet_srtp");

pub const SrtpError = srtp.SrtpError;
pub const key_length = srtp.key_length;
pub const key_length_256 = srtp.key_length_256;
pub const salt_length = srtp.salt_length;
pub const tag_length = srtp.tag_length;
pub const maximum_packet = srtp.maximum_packet;
pub const max_ssrc_streams = srtp.max_ssrc_streams;
pub const KeyMaterial = srtp.KeyMaterial;
pub const Config = srtp.Config;
pub const SrtpDirection = srtp.SrtpDirection;
pub const SrtpRtpContext = srtp.SrtpRtpContext;
pub const SrtcpContext = srtp.SrtcpContext;

test "crypto transport re-exports canonical rivulet_srtp API" {
    try std.testing.expect(srtp.Config == Config);
    try std.testing.expect(srtp.SrtpRtpContext == SrtpRtpContext);
    try std.testing.expect(@TypeOf(SrtpRtpContext.init) != void);
    try std.testing.expect(@TypeOf(SrtcpContext.init) != void);
}
