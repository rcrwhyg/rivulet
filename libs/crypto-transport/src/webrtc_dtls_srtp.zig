const std = @import("std");
const dtls = @import("rivulet_dtls");
const dtls_srtp = dtls.dtls_srtp;

pub const DtlsSrtpError = dtls_srtp.DtlsSrtpError;
pub const ProtectionProfile = dtls_srtp.ProtectionProfile;
pub const DtlsRole = dtls_srtp.DtlsRole;
pub const ExportedKeyingMaterial = dtls_srtp.ExportedKeyingMaterial;
pub const SessionKeys = dtls_srtp.SessionKeys;
pub const expectedExportedLength = dtls_srtp.expectedExportedLength;
pub const deriveSessionKeys = dtls_srtp.deriveSessionKeys;
pub const createExportedKeyingMaterial = dtls_srtp.createExportedKeyingMaterial;
pub const verifyRemoteFingerprint = dtls_srtp.verifyRemoteFingerprint;

test "crypto transport re-exports canonical DTLS-SRTP API" {
    try std.testing.expect(dtls_srtp.ProtectionProfile == ProtectionProfile);
    try std.testing.expect(dtls_srtp.SessionKeys == SessionKeys);
    try std.testing.expect(@TypeOf(deriveSessionKeys) != void);
    try std.testing.expect(@TypeOf(verifyRemoteFingerprint) != void);
}
