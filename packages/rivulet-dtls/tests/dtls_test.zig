const std = @import("std");
const dtls = @import("rivulet_dtls");

test "rivulet_dtls exposes canonical DTLS submodules" {
    try std.testing.expect(dtls.record.Record != void);
    try std.testing.expect(dtls.hello.DtlsHelloNegotiator != void);
    try std.testing.expect(dtls.ecdhe.EcdheKeyPair != void);
    try std.testing.expect(dtls.key_schedule.TranscriptHasher != void);
    try std.testing.expect(dtls.cipher.RecordCipher != void);
    try std.testing.expect(dtls.exporter.DtlsExporterError != void);
    try std.testing.expect(dtls.handshake_state.DtlsHandshake != void);
}
