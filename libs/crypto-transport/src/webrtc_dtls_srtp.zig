const std = @import("std");
const dtls = @import("rivulet_dtls");
const dtls_srtp = dtls.dtls_srtp;
const sdp = @import("rivulet_sdp");

pub fn fromSdpFingerprint(value: sdp.Fingerprint) dtls.Fingerprint {
    return .{ .bytes = value.bytes };
}

pub fn matchesSdpFingerprint(
    fingerprint: dtls.Fingerprint,
    sdp_fingerprint: sdp.Fingerprint,
) bool {
    return fingerprint.eql(fromSdpFingerprint(sdp_fingerprint));
}

pub fn deriveSessionKeys(
    profile: dtls_srtp.ProtectionProfile,
    dtls_role: dtls_srtp.DtlsRole,
    exported: []const u8,
    remote_fingerprint: sdp.Fingerprint,
) dtls_srtp.DtlsSrtpError!dtls_srtp.SessionKeys {
    return dtls_srtp.deriveSessionKeys(
        profile,
        dtls_role,
        exported,
        fromSdpFingerprint(remote_fingerprint),
    );
}

pub fn verifyRemoteFingerprint(
    signaling_fingerprint: sdp.Fingerprint,
    verified_fingerprint: sdp.Fingerprint,
) dtls_srtp.DtlsSrtpError!void {
    return dtls_srtp.verifyRemoteFingerprint(
        fromSdpFingerprint(signaling_fingerprint),
        fromSdpFingerprint(verified_fingerprint),
    );
}

test "WebRTC DTLS-SRTP adapter converts SDP fingerprints" {
    const sdp_fp: sdp.Fingerprint = .{ .bytes = @splat(0x5a) };
    const dtls_fp = fromSdpFingerprint(sdp_fp);
    try std.testing.expect(dtls_fp.eql(dtls.Fingerprint{ .bytes = @splat(0x5a) }));
    try std.testing.expect(matchesSdpFingerprint(dtls_fp, sdp_fp));
}
