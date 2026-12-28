const std = @import("std");
const dtls = @import("rivulet_dtls");
const dtls_srtp = dtls.dtls_srtp;
const sdp = @import("rivulet_sdp");

pub const DtlsSrtpError = dtls_srtp.DtlsSrtpError;
pub const ProtectionProfile = dtls_srtp.ProtectionProfile;
pub const DtlsRole = dtls_srtp.DtlsRole;
pub const ExportedKeyingMaterial = dtls_srtp.ExportedKeyingMaterial;
pub const SessionKeys = dtls_srtp.SessionKeys;
pub const Fingerprint = dtls.Fingerprint;
pub const expectedExportedLength = dtls_srtp.expectedExportedLength;
pub const createExportedKeyingMaterial = dtls_srtp.createExportedKeyingMaterial;

pub fn fromSdpFingerprint(value: sdp.Fingerprint) Fingerprint {
    return .{ .bytes = value.bytes };
}

pub fn matchesSdpFingerprint(
    fingerprint: Fingerprint,
    sdp_fingerprint: sdp.Fingerprint,
) bool {
    return fingerprint.eql(fromSdpFingerprint(sdp_fingerprint));
}

pub fn deriveSessionKeys(
    profile: ProtectionProfile,
    dtls_role: DtlsRole,
    exported: []const u8,
    remote_fingerprint: sdp.Fingerprint,
) DtlsSrtpError!SessionKeys {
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
) DtlsSrtpError!void {
    return dtls_srtp.verifyRemoteFingerprint(
        fromSdpFingerprint(signaling_fingerprint),
        fromSdpFingerprint(verified_fingerprint),
    );
}

test "crypto transport re-exports canonical DTLS-SRTP API" {
    try std.testing.expect(dtls_srtp.ProtectionProfile == ProtectionProfile);
    try std.testing.expect(dtls_srtp.SessionKeys == SessionKeys);
    try std.testing.expect(dtls.Fingerprint == Fingerprint);
    try std.testing.expect(@TypeOf(deriveSessionKeys) != void);
    try std.testing.expect(@TypeOf(verifyRemoteFingerprint) != void);
}
