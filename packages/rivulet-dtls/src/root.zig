//! Bounded sans-I/O DTLS 1.2 protocol package covering record framing,
//! handshake bodies, Hello negotiation, P-256 ECDHE authentication, key
//! schedule, AEAD record protection, self-signed X.509 validation, key export
//! and the handshake state machine.

pub const record = @import("webrtc_dtls.zig");
pub const fingerprint = @import("fingerprint.zig");
pub const Fingerprint = fingerprint.Fingerprint;
pub const handshake = @import("webrtc_dtls_handshake.zig");
pub const hello = @import("webrtc_dtls_hello.zig");
pub const ecdhe = @import("webrtc_dtls_ecdhe.zig");
pub const key_schedule = @import("webrtc_dtls_key_schedule.zig");
pub const cipher = @import("webrtc_dtls_cipher.zig");
pub const exporter = @import("webrtc_dtls_exporter.zig");
pub const x509 = @import("webrtc_dtls_x509.zig");
pub const handshake_state = @import("webrtc_dtls_handshake_state.zig");
pub const dtls_srtp = @import("dtls_srtp.zig");

comptime {
    _ = record;
    _ = fingerprint;
    _ = handshake;
    _ = hello;
    _ = ecdhe;
    _ = key_schedule;
    _ = cipher;
    _ = exporter;
    _ = x509;
    _ = handshake_state;
    _ = dtls_srtp;
}
