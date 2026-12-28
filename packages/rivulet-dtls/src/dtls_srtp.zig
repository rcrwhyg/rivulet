const std = @import("std");
const fingerprint_mod = @import("fingerprint.zig");
const Fingerprint = fingerprint_mod.Fingerprint;
const srtp = @import("rivulet_srtp");

/// Converts DTLS-SRTP exported keying material into bounded SRTP/SRTCP
/// configurations. A DTLS handshake state machine supplies the master secret,
/// and `webrtc_dtls_exporter` performs the RFC 5705/RFC 5764 export operation.
pub const DtlsSrtpError = std.mem.Allocator.Error || srtp.SrtpError || error{
    UnsupportedProfile,
    InvalidExportedKeyingMaterial,
    FingerprintMismatch,
    InvalidDtlsRole,
};

pub const ProtectionProfile = enum(u16) {
    aes_128_gcm = 0x0007,
    aes_256_gcm = 0x0008,

    pub fn keyLength(self: ProtectionProfile) usize {
        return switch (self) {
            .aes_128_gcm => 16,
            .aes_256_gcm => 32,
        };
    }

    pub fn saltLength(self: ProtectionProfile) usize {
        _ = self;
        return 12;
    }

    pub fn exportedLength(self: ProtectionProfile) usize {
        return 2 * (self.keyLength() + self.saltLength());
    }

    pub fn toSrtpConfig(self: ProtectionProfile) srtp.Config {
        return switch (self) {
            .aes_128_gcm => srtp.Config.aes128(@splat(0), @splat(0)),
            .aes_256_gcm => srtp.Config.aes256(@splat(0), @splat(0)),
        };
    }
};

pub const DtlsRole = enum(u8) {
    client,
    server,
};

pub const ExportedKeyingMaterial = struct {
    profile: ProtectionProfile,
    bytes: []u8,

    pub fn deinit(self: *ExportedKeyingMaterial, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.bytes);
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

pub const SessionKeys = struct {
    profile: ProtectionProfile,
    srtp_send: srtp.Config,
    srtp_receive: srtp.Config,
    srtcp_send: srtp.Config,
    srtcp_receive: srtp.Config,
    remote_fingerprint: Fingerprint,

    pub fn deinit(self: *SessionKeys) void {
        self.srtp_send.key.secureZero();
        std.crypto.secureZero(u8, &self.srtp_send.salt);
        self.srtp_receive.key.secureZero();
        std.crypto.secureZero(u8, &self.srtp_receive.salt);
        self.srtcp_send.key.secureZero();
        std.crypto.secureZero(u8, &self.srtcp_send.salt);
        self.srtcp_receive.key.secureZero();
        std.crypto.secureZero(u8, &self.srtcp_receive.salt);
        self.* = undefined;
    }
};

pub fn expectedExportedLength(profile: ProtectionProfile) usize {
    return profile.exportedLength();
}

const label_srtp_encryption: u8 = 0x00;
const label_srtp_salt: u8 = 0x02;
const label_srtcp_encryption: u8 = 0x03;
const label_srtcp_salt: u8 = 0x05;

/// RFC 7714 Section 11 / RFC 3711 Appendix B.3 AES-CM PRF with kdr = 0.
fn deriveAesCmPrf(
    profile: ProtectionProfile,
    label: u8,
    master_key: []const u8,
    master_salt: []const u8,
    output: []u8,
) DtlsSrtpError!void {
    if (master_key.len != profile.keyLength() or
        master_salt.len != profile.saltLength() or output.len == 0)
    {
        return error.InvalidExportedKeyingMaterial;
    }
    var input: [16]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &input);
    @memcpy(input[0..master_salt.len], master_salt);
    input[7] ^= label;

    var produced: usize = 0;
    var block_index: u16 = 0;
    while (produced < output.len) : (block_index += 1) {
        std.mem.writeInt(u16, input[14..16], block_index, .big);
        var encrypted: [16]u8 = undefined;
        switch (profile) {
            .aes_128_gcm => {
                const aes = std.crypto.core.aes.Aes128.initEnc(master_key[0..16].*);
                aes.encrypt(&encrypted, &input);
            },
            .aes_256_gcm => {
                const aes = std.crypto.core.aes.Aes256.initEnc(master_key[0..32].*);
                aes.encrypt(&encrypted, &input);
            },
        }
        const take = @min(output.len - produced, encrypted.len);
        @memcpy(output[produced..][0..take], encrypted[0..take]);
        produced += take;
        std.crypto.secureZero(u8, &encrypted);
    }
}

fn keyBytes(key: *srtp.KeyMaterial) []u8 {
    return switch (key.*) {
        .aes_128_gcm => |*bytes| bytes,
        .aes_256_gcm => |*bytes| bytes,
    };
}

fn deriveDirectionalKeys(
    profile: ProtectionProfile,
    master_key: []const u8,
    master_salt: []const u8,
    srtp_config: *srtp.Config,
    srtcp_config: *srtp.Config,
) DtlsSrtpError!void {
    try deriveAesCmPrf(
        profile,
        label_srtp_encryption,
        master_key,
        master_salt,
        keyBytes(&srtp_config.key),
    );
    try deriveAesCmPrf(profile, label_srtp_salt, master_key, master_salt, &srtp_config.salt);
    try deriveAesCmPrf(
        profile,
        label_srtcp_encryption,
        master_key,
        master_salt,
        keyBytes(&srtcp_config.key),
    );
    try deriveAesCmPrf(profile, label_srtcp_salt, master_key, master_salt, &srtcp_config.salt);
}

/// Derives RFC 7714 SRTP and SRTCP session keys from DTLS-SRTP exported master
/// material. `dtls_role` determines whether client_write_* or server_write_*
/// protects outbound traffic. Both AES-128-GCM and AES-256-GCM profiles are
/// supported.
pub fn deriveSessionKeys(
    profile: ProtectionProfile,
    dtls_role: DtlsRole,
    exported: []const u8,
    remote_fingerprint: Fingerprint,
) DtlsSrtpError!SessionKeys {
    if (exported.len != profile.exportedLength()) return error.InvalidExportedKeyingMaterial;
    const empty_config = profile.toSrtpConfig();
    const key_len = profile.keyLength();
    const salt_len = profile.saltLength();

    const client_key = exported[0..key_len];
    const server_key = exported[key_len .. key_len * 2];
    const client_salt = exported[key_len * 2 ..][0..salt_len];
    const server_salt = exported[key_len * 2 + salt_len ..][0..salt_len];

    var keys: SessionKeys = .{
        .profile = profile,
        .srtp_send = empty_config,
        .srtp_receive = empty_config,
        .srtcp_send = empty_config,
        .srtcp_receive = empty_config,
        .remote_fingerprint = remote_fingerprint,
    };
    errdefer keys.deinit();
    switch (dtls_role) {
        .client => {
            try deriveDirectionalKeys(
                profile,
                client_key,
                client_salt,
                &keys.srtp_send,
                &keys.srtcp_send,
            );
            try deriveDirectionalKeys(
                profile,
                server_key,
                server_salt,
                &keys.srtp_receive,
                &keys.srtcp_receive,
            );
        },
        .server => {
            try deriveDirectionalKeys(
                profile,
                server_key,
                server_salt,
                &keys.srtp_send,
                &keys.srtcp_send,
            );
            try deriveDirectionalKeys(
                profile,
                client_key,
                client_salt,
                &keys.srtp_receive,
                &keys.srtcp_receive,
            );
        },
    }
    return keys;
}

/// Allocates an empty exported-keying-material buffer for callers that supply
/// externally derived bytes. Use `webrtc_dtls_exporter.exportSrtpKeyingMaterial`
/// when deriving material from a DTLS master secret.
pub fn createExportedKeyingMaterial(
    allocator: std.mem.Allocator,
    profile: ProtectionProfile,
) DtlsSrtpError!ExportedKeyingMaterial {
    const bytes = allocator.alloc(u8, profile.exportedLength()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    errdefer {
        std.crypto.secureZero(u8, bytes);
        allocator.free(bytes);
    }
    return .{ .profile = profile, .bytes = bytes };
}

pub fn verifyRemoteFingerprint(
    signaling_fingerprint: Fingerprint,
    verified_dtls_fingerprint: Fingerprint,
) DtlsSrtpError!void {
    if (!signaling_fingerprint.eql(verified_dtls_fingerprint)) return error.FingerprintMismatch;
}
