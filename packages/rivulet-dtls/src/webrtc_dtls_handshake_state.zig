const std = @import("std");
const dtls = @import("webrtc_dtls.zig");
const handshake = @import("webrtc_dtls_handshake.zig");
const hello = @import("webrtc_dtls_hello.zig");
const ecdhe = @import("webrtc_dtls_ecdhe.zig");
const key_schedule = @import("webrtc_dtls_key_schedule.zig");
const cipher = @import("webrtc_dtls_cipher.zig");
const exporter = @import("webrtc_dtls_exporter.zig");
const dtls_srtp = @import("dtls_srtp.zig");
const x509 = @import("webrtc_dtls_x509.zig");
const fingerprint_mod = @import("fingerprint.zig");
const Fingerprint = fingerprint_mod.Fingerprint;

/// Bounded, sans-I/O DTLS 1.2 handshake state machine for the WebRTC
/// P-256 ECDSA/SHA-256 + AEAD cipher-suite profile.
///
/// The core owns handshake state, transcript hashing, record epochs and
/// sequence numbers, while callers own UDP I/O, timers and retransmission
/// scheduling.
pub const DtlsHandshakeError = dtls.DtlsError ||
    handshake.DtlsHandshakeError ||
    hello.DtlsHelloError ||
    ecdhe.DtlsEcdheError ||
    key_schedule.DtlsKeyScheduleError ||
    cipher.DtlsCipherError ||
    exporter.DtlsExporterError ||
    x509.DtlsX509Error || error{
    InvalidConfig,
    InvalidState,
    UnexpectedMessage,
    UnexpectedRecord,
    UnexpectedEpoch,
    MissingCertificate,
    UnexpectedCertificate,
    CertificateKeyMismatch,
    HandshakeNotEstablished,
    HandshakeVerificationFailed,
    PeerAlert,
    PeerClosed,
    TooManyBufferedMessages,
    ConflictingMessage,
    SequenceNumberOverflow,
    MultipleApplicationDataRecords,
    UnsupportedCertificateRequest,
    RenegotiationUnsupported,
    RenegotiationLimit,
};

pub const max_buffered_messages = 8;
pub const application_data_replay_window: usize = 64;
pub const max_record_epochs: usize = 3;
const max_fragment_body = dtls.max_record_payload - dtls.handshake_header_length;
const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P256 = std.crypto.ecc.P256;

pub const Role = enum(u8) {
    client,
    server,
};

pub const State = enum(u8) {
    initial,
    server_wait_client_hello,
    server_wait_client_flight,
    client_wait_hello_verify,
    client_wait_server_flight,
    client_wait_server_finished,
    established,
    failed,
};

pub const RenegotiationConfig = struct {
    /// Caller-supplied fresh CSPRNG value for the renegotiation handshake.
    local_random: [handshake.random_length]u8,
    /// Caller-supplied fresh CSPRNG seed for the renegotiation ECDHE key pair.
    ephemeral_seed: [32]u8,
};

pub const Config = struct {
    role: Role,
    /// Caller-supplied CSPRNG value used as client_random or server_random.
    local_random: [handshake.random_length]u8,
    /// Caller-supplied CSPRNG seed for the ephemeral P-256 ECDHE key pair.
    ephemeral_seed: [32]u8,
    /// Required for server-role cookie generation; ignored by clients.
    cookie_secret: [hello.cookie_length]u8 = @splat(0),
    cipher_suites: []const u16,
    srtp_profiles: []const u16,
    local_certificate_der: []const u8,
    /// Raw P-256 scalar matching `local_certificate_der`.
    local_private_key: [32]u8,
    expected_peer_fingerprint: Fingerprint,
    /// Server role only: request and verify the peer's certificate.
    require_client_certificate: bool = true,
    require_extended_master_secret: bool = true,
    /// Server role cookie binding context (for example, a peer endpoint tag).
    peer_context: []const u8 = &.{},
    /// Optional caller-supplied timestamp used to check certificate validity.
    now_unix_seconds: ?i64 = null,
    /// Optional fresh randomness enabling one client-initiated DTLS
    /// renegotiation on this handshake instance.
    renegotiation: ?RenegotiationConfig = null,
};

/// Owned result of processing one DTLS datagram. `datagram` is an immediate
/// outbound flight, `application_data` is decrypted content-type-23 plaintext,
/// and `completed` reflects whether the handshake is established.
pub const Outcome = struct {
    datagram: ?[]u8 = null,
    application_data: ?[]u8 = null,
    completed: bool = false,
    renegotiated: bool = false,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        if (self.datagram) |bytes| allocator.free(bytes);
        if (self.application_data) |bytes| allocator.free(bytes);
        self.* = undefined;
    }
};

const BufferedMessage = struct {
    message_type: dtls.HandshakeType,
    message_seq: u16,
    body: []u8,
};

const OutboundBuilder = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayListUnmanaged(u8) = .empty,

    fn init(allocator: std.mem.Allocator) OutboundBuilder {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *OutboundBuilder) void {
        self.bytes.deinit(self.allocator);
    }

    fn append(self: *OutboundBuilder, data: []const u8) DtlsHandshakeError!void {
        if (data.len > dtls.max_datagram_length - self.bytes.items.len) {
            return error.PacketTooLarge;
        }
        try self.bytes.appendSlice(self.allocator, data);
    }

    fn finish(self: *OutboundBuilder) std.mem.Allocator.Error![]u8 {
        return self.bytes.toOwnedSlice(self.allocator);
    }
};

pub const DtlsHandshake = struct {
    allocator: std.mem.Allocator,
    role: Role,
    state: State = .initial,
    require_client_certificate: bool,
    require_extended_master_secret: bool,
    now_unix_seconds: ?i64,
    expected_peer_fingerprint: Fingerprint,

    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    cookie_secret: [hello.cookie_length]u8,
    cipher_suites_storage: [hello.max_cipher_suites]u16,
    cipher_suite_count: usize,
    srtp_profiles_storage: [hello.max_srtp_profiles]u16,
    srtp_profile_count: usize,
    peer_context_storage: [hello.max_peer_context_length]u8,
    peer_context_length: usize,
    local_certificate: []u8,
    signing_key: EcdsaP256Sha256.KeyPair,
    ephemeral: ecdhe.EcdheKeyPair,

    reassembler: dtls.HandshakeReassembler,
    buffered: [max_buffered_messages]?BufferedMessage = @splat(null),
    transcript_sha256: key_schedule.TranscriptHasher,
    transcript_sha384: key_schedule.TranscriptHasher,
    next_send_sequence: u16 = 0,
    next_peer_sequence: u16 = 0,
    send_record_sequence: [max_record_epochs]u48 = @splat(0),
    send_epoch: u16 = 0,
    receive_epoch: u16 = 0,
    receive_application_highest: ?u48 = null,
    receive_application_bitmap: u64 = 0,
    local_ccs_sent: bool = false,
    peer_ccs_received: bool = false,
    client_cookie: [handshake.max_cookie]u8 = @splat(0),
    client_cookie_length: usize = 0,
    client_hello_cookie_sent: bool = false,

    cipher_suite: ?u16 = null,
    hash_algorithm: ?key_schedule.HashAlgorithm = null,
    srtp_profile: ?u16 = null,
    extended_master_secret: bool = false,
    peer_requested_certificate: bool = false,
    server_got_client_certificate: bool = false,
    server_got_client_key_exchange: bool = false,
    server_got_certificate_verify: bool = false,
    has_peer_certificate: bool = false,
    peer_public_key: [x509.public_key_length]u8 = @splat(0),
    peer_fingerprint: ?Fingerprint = null,
    has_pre_master_secret: bool = false,
    pre_master_secret: [ecdhe.p256_shared_secret_length]u8 = @splat(0),
    has_master_secret: bool = false,
    master_secret: key_schedule.MasterSecret = @splat(0),
    send_cipher: ?cipher.RecordCipher = null,
    receive_cipher: ?cipher.RecordCipher = null,
    next_send_cipher: ?cipher.RecordCipher = null,
    next_receive_cipher: ?cipher.RecordCipher = null,
    client_finished_verify_data: key_schedule.VerifyData = @splat(0),
    server_finished_verify_data: key_schedule.VerifyData = @splat(0),
    renegotiation: ?RenegotiationConfig = null,
    renegotiating: bool = false,
    peer_alert: ?handshake.Alert = null,
    last_flight: ?[]u8 = null,

    pub fn init(allocator: std.mem.Allocator, config: Config) DtlsHandshakeError!DtlsHandshake {
        if (allZero(&config.local_random) or allZero(&config.ephemeral_seed)) {
            return error.InvalidConfig;
        }
        if (config.cipher_suites.len == 0 or
            config.cipher_suites.len > hello.max_cipher_suites)
        {
            return error.InvalidConfig;
        }
        if (config.srtp_profiles.len == 0 or
            config.srtp_profiles.len > hello.max_srtp_profiles)
        {
            return error.InvalidConfig;
        }
        if (config.peer_context.len > hello.max_peer_context_length) {
            return error.InvalidConfig;
        }
        if (config.role == .server and allZero(&config.cookie_secret)) {
            return error.InvalidConfig;
        }
        if (config.renegotiation) |renegotiation| {
            if (allZero(&renegotiation.local_random) or
                allZero(&renegotiation.ephemeral_seed))
            {
                return error.InvalidConfig;
            }
        }
        for (config.cipher_suites) |suite| {
            if (!isSupportedEcdsaSuite(suite)) return error.UnsupportedCipherSuite;
            _ = try key_schedule.hashAlgorithmForCipherSuite(suite);
            _ = try cipher.cipherAlgorithm(suite);
        }
        for (config.srtp_profiles) |profile| {
            _ = try exporter.protectionProfileFromId(profile);
        }

        const local_cert = try x509.validateSelfSignedP256Certificate(
            config.local_certificate_der,
            .{ .now_unix_seconds = config.now_unix_seconds },
        );
        var scalar = P256.scalar.Scalar.fromBytes(config.local_private_key, .big) catch
            return error.InvalidConfig;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&scalar));
        if (scalar.isZero()) return error.InvalidConfig;
        const secret_key = EcdsaP256Sha256.SecretKey.fromBytes(config.local_private_key) catch
            return error.InvalidConfig;
        var signing_key = EcdsaP256Sha256.KeyPair.fromSecretKey(secret_key) catch
            return error.InvalidConfig;
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&signing_key));
        const signing_public_key = signing_key.public_key.toUncompressedSec1();
        if (!std.mem.eql(u8, &signing_public_key, &local_cert.public_key)) {
            return error.CertificateKeyMismatch;
        }

        var ephemeral = try ecdhe.keyPairFromSeed(config.ephemeral_seed);
        errdefer ephemeral.deinit();
        const local_certificate = try allocator.dupe(u8, config.local_certificate_der);
        errdefer allocator.free(local_certificate);

        var cipher_suites_storage: [hello.max_cipher_suites]u16 = @splat(0);
        @memcpy(cipher_suites_storage[0..config.cipher_suites.len], config.cipher_suites);
        var srtp_profiles_storage: [hello.max_srtp_profiles]u16 = @splat(0);
        @memcpy(srtp_profiles_storage[0..config.srtp_profiles.len], config.srtp_profiles);
        var peer_context_storage: [hello.max_peer_context_length]u8 = @splat(0);
        @memcpy(peer_context_storage[0..config.peer_context.len], config.peer_context);

        const zero_random: [handshake.random_length]u8 = @splat(0);
        var client_random = zero_random;
        var server_random = zero_random;
        switch (config.role) {
            .client => client_random = config.local_random,
            .server => server_random = config.local_random,
        }

        const state = DtlsHandshake{
            .allocator = allocator,
            .role = config.role,
            .require_client_certificate = config.require_client_certificate,
            .require_extended_master_secret = config.require_extended_master_secret,
            .now_unix_seconds = config.now_unix_seconds,
            .expected_peer_fingerprint = config.expected_peer_fingerprint,
            .client_random = client_random,
            .server_random = server_random,
            .cookie_secret = config.cookie_secret,
            .cipher_suites_storage = cipher_suites_storage,
            .cipher_suite_count = config.cipher_suites.len,
            .srtp_profiles_storage = srtp_profiles_storage,
            .srtp_profile_count = config.srtp_profiles.len,
            .peer_context_storage = peer_context_storage,
            .peer_context_length = config.peer_context.len,
            .local_certificate = local_certificate,
            .signing_key = signing_key,
            .ephemeral = ephemeral,
            .reassembler = dtls.HandshakeReassembler.init(allocator),
            .transcript_sha256 = key_schedule.TranscriptHasher.init(.sha256),
            .transcript_sha384 = key_schedule.TranscriptHasher.init(.sha384),
            .renegotiation = config.renegotiation,
        };

        std.crypto.secureZero(u8, std.mem.asBytes(&signing_key));
        std.crypto.secureZero(u8, std.mem.asBytes(&ephemeral));
        return state;
    }

    pub fn deinit(self: *DtlsHandshake) void {
        if (self.send_cipher) |*send| {
            send.deinit();
            self.send_cipher = null;
        }
        if (self.receive_cipher) |*receive| {
            receive.deinit();
            self.receive_cipher = null;
        }
        if (self.next_send_cipher) |*send| {
            send.deinit();
            self.next_send_cipher = null;
        }
        if (self.next_receive_cipher) |*receive| {
            receive.deinit();
            self.next_receive_cipher = null;
        }
        self.reassembler.deinit();
        for (&self.buffered) |*slot| {
            if (slot.*) |*message| {
                self.allocator.free(message.body);
                slot.* = null;
            }
        }
        if (self.last_flight) |flight| {
            self.allocator.free(flight);
            self.last_flight = null;
        }
        if (self.local_certificate.len != 0) {
            self.allocator.free(self.local_certificate);
        }
        self.ephemeral.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.signing_key));
        std.crypto.secureZero(u8, &self.master_secret);
        std.crypto.secureZero(u8, &self.pre_master_secret);
        std.crypto.secureZero(u8, &self.cookie_secret);
        std.crypto.secureZero(u8, &self.client_finished_verify_data);
        std.crypto.secureZero(u8, &self.server_finished_verify_data);
        if (self.renegotiation) |*renegotiation| {
            std.crypto.secureZero(u8, std.mem.asBytes(renegotiation));
            self.renegotiation = null;
        }
        self.* = undefined;
    }

    pub fn currentState(self: *const DtlsHandshake) State {
        return self.state;
    }

    pub fn isEstablished(self: *const DtlsHandshake) bool {
        return self.state == .established;
    }

    pub fn isRenegotiating(self: *const DtlsHandshake) bool {
        return self.renegotiating;
    }

    pub fn selectedCipherSuite(self: *const DtlsHandshake) ?u16 {
        return self.cipher_suite;
    }

    pub fn selectedSrtpProfile(self: *const DtlsHandshake) ?u16 {
        return self.srtp_profile;
    }

    pub fn usesExtendedMasterSecret(self: *const DtlsHandshake) bool {
        return self.extended_master_secret;
    }

    pub fn verifiedPeerFingerprint(self: *const DtlsHandshake) ?Fingerprint {
        return self.peer_fingerprint;
    }

    pub fn receivedAlert(self: *const DtlsHandshake) ?handshake.Alert {
        return self.peer_alert;
    }

    pub fn start(self: *DtlsHandshake) DtlsHandshakeError!Outcome {
        const outcome = self.startInner() catch |err| {
            self.state = .failed;
            return err;
        };
        return outcome;
    }

    fn startInner(self: *DtlsHandshake) DtlsHandshakeError!Outcome {
        if (self.state != .initial) return error.InvalidState;
        switch (self.role) {
            .server => {
                self.state = .server_wait_client_hello;
                return .{};
            },
            .client => {
                var outbound = OutboundBuilder.init(self.allocator);
                defer outbound.deinit();
                const body = try self.buildClientHello(&.{});
                defer self.allocator.free(body);
                const sequence = try self.allocateHandshakeSequence();
                try self.appendHandshakeMessage(&outbound, .client_hello, sequence, body);
                try self.updateTranscript(.client_hello, sequence, body);
                const wire = try outbound.finish();
                errdefer self.allocator.free(wire);
                try self.rememberFlight(wire);
                self.state = .client_wait_hello_verify;
                return .{ .datagram = wire };
            },
        }
    }

    pub fn startRenegotiation(self: *DtlsHandshake) DtlsHandshakeError!Outcome {
        if (self.state != .established or self.role != .client) {
            return error.InvalidState;
        }
        var renegotiation = self.renegotiation orelse
            return error.RenegotiationUnsupported;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&renegotiation));
        if (self.send_epoch == 0 or self.receive_epoch == 0 or
            self.send_epoch + 1 >= max_record_epochs or
            self.receive_epoch + 1 >= max_record_epochs)
        {
            return error.RenegotiationLimit;
        }
        const outcome = self.startRenegotiationInner(&renegotiation) catch |err| {
            self.state = .failed;
            return err;
        };
        return outcome;
    }

    fn startRenegotiationInner(
        self: *DtlsHandshake,
        renegotiation: *const RenegotiationConfig,
    ) DtlsHandshakeError!Outcome {
        try self.beginRenegotiation(renegotiation);

        var outbound = OutboundBuilder.init(self.allocator);
        defer outbound.deinit();
        const body = try self.buildClientHello(&.{});
        defer self.allocator.free(body);
        const sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            &outbound,
            .client_hello,
            sequence,
            body,
        );
        try self.updateTranscript(.client_hello, sequence, body);
        const wire = try outbound.finish();
        errdefer self.allocator.free(wire);
        try self.rememberFlight(wire);
        self.state = .client_wait_hello_verify;
        return .{ .datagram = wire };
    }

    fn beginRenegotiation(
        self: *DtlsHandshake,
        config: *const RenegotiationConfig,
    ) DtlsHandshakeError!void {
        const new_ephemeral = try ecdhe.keyPairFromSeed(config.ephemeral_seed);

        self.reassembler.deinit();
        self.reassembler = dtls.HandshakeReassembler.init(self.allocator);
        for (&self.buffered) |*slot| {
            if (slot.*) |*message| {
                self.allocator.free(message.body);
                slot.* = null;
            }
        }
        if (self.last_flight) |flight| {
            self.allocator.free(flight);
            self.last_flight = null;
        }
        if (self.next_send_cipher) |*value| {
            value.deinit();
            self.next_send_cipher = null;
        }
        if (self.next_receive_cipher) |*value| {
            value.deinit();
            self.next_receive_cipher = null;
        }
        self.ephemeral.deinit();
        self.ephemeral = new_ephemeral;

        self.client_random = @splat(0);
        self.server_random = @splat(0);
        switch (self.role) {
            .client => self.client_random = config.local_random,
            .server => self.server_random = config.local_random,
        }
        if (self.renegotiation) |*stored| {
            std.crypto.secureZero(u8, std.mem.asBytes(stored));
            self.renegotiation = null;
        }
        self.renegotiating = true;
        self.next_send_sequence = 0;
        self.next_peer_sequence = 0;
        self.local_ccs_sent = false;
        self.peer_ccs_received = false;
        self.client_cookie = @splat(0);
        self.client_cookie_length = 0;
        self.client_hello_cookie_sent = false;
        self.cipher_suite = null;
        self.hash_algorithm = null;
        self.srtp_profile = null;
        self.extended_master_secret = false;
        self.peer_requested_certificate = false;
        self.server_got_client_certificate = false;
        self.server_got_client_key_exchange = false;
        self.server_got_certificate_verify = false;
        self.has_peer_certificate = false;
        self.peer_public_key = @splat(0);
        self.peer_fingerprint = null;
        self.has_pre_master_secret = false;
        std.crypto.secureZero(u8, &self.pre_master_secret);
        self.has_master_secret = false;
        std.crypto.secureZero(u8, &self.master_secret);
        self.peer_alert = null;
        if (self.send_epoch + 1 < self.send_record_sequence.len) {
            self.send_record_sequence[self.send_epoch + 1] = 0;
        }
        self.resetTranscript();
    }

    pub fn handleDatagram(
        self: *DtlsHandshake,
        datagram: []const u8,
    ) DtlsHandshakeError!Outcome {
        const outcome = self.handleDatagramInner(datagram) catch |err| {
            self.state = .failed;
            return err;
        };
        return outcome;
    }

    fn handleDatagramInner(
        self: *DtlsHandshake,
        datagram: []const u8,
    ) DtlsHandshakeError!Outcome {
        if (self.state == .initial or self.state == .failed) return error.InvalidState;
        if (datagram.len == 0) return error.Truncated;
        const was_renegotiating = self.renegotiating;

        var outbound = OutboundBuilder.init(self.allocator);
        defer outbound.deinit();
        var retransmit_requested = false;
        var application_data: ?[]u8 = null;
        errdefer if (application_data) |bytes| self.allocator.free(bytes);

        var iterator = try dtls.RecordIterator.init(datagram);
        while (try iterator.next()) |record| {
            try self.consumeRecord(
                &record,
                &outbound,
                &retransmit_requested,
                &application_data,
            );
        }
        const renegotiated_now =
            was_renegotiating and !self.renegotiating and self.state == .established;

        if (outbound.bytes.items.len != 0) {
            const wire = try outbound.finish();
            errdefer self.allocator.free(wire);
            try self.rememberFlight(wire);
            return .{
                .datagram = wire,
                .application_data = application_data,
                .completed = self.state == .established,
                .renegotiated = renegotiated_now,
            };
        }
        if (retransmit_requested) {
            if (try self.duplicateLastFlight()) |wire| {
                return .{
                    .datagram = wire,
                    .application_data = application_data,
                    .completed = self.state == .established,
                    .renegotiated = renegotiated_now,
                };
            }
        }
        return .{
            .application_data = application_data,
            .completed = self.state == .established,
            .renegotiated = renegotiated_now,
        };
    }

    pub fn retransmit(self: *DtlsHandshake) DtlsHandshakeError!?[]u8 {
        if (self.state == .initial or self.state == .established or self.state == .failed) {
            return null;
        }
        return self.duplicateLastFlight();
    }

    pub fn exportKeyingMaterial(
        self: *const DtlsHandshake,
        label: []const u8,
        context: ?[]const u8,
        output: []u8,
    ) DtlsHandshakeError!void {
        if (self.state != .established) return error.HandshakeNotEstablished;
        const hash_algorithm = self.hash_algorithm orelse return error.InvalidState;
        try exporter.exportKeyingMaterial(
            &self.master_secret,
            hash_algorithm,
            self.client_random,
            self.server_random,
            label,
            context,
            output,
        );
    }

    pub fn exportSrtpKeyingMaterial(
        self: *const DtlsHandshake,
    ) DtlsHandshakeError!dtls_srtp.ExportedKeyingMaterial {
        if (self.state != .established) return error.HandshakeNotEstablished;
        const cipher_suite = self.cipher_suite orelse return error.InvalidState;
        const profile_id = self.srtp_profile orelse return error.InvalidState;
        const profile = try exporter.protectionProfileFromId(profile_id);
        return exporter.exportSrtpKeyingMaterial(
            self.allocator,
            &self.master_secret,
            cipher_suite,
            self.client_random,
            self.server_random,
            profile,
        );
    }

    pub fn deriveSrtpSessionKeys(
        self: *const DtlsHandshake,
    ) DtlsHandshakeError!dtls_srtp.SessionKeys {
        if (self.state != .established) return error.HandshakeNotEstablished;
        const cipher_suite = self.cipher_suite orelse return error.InvalidState;
        const profile_id = self.srtp_profile orelse return error.InvalidState;
        const dtls_role: dtls_srtp.DtlsRole = switch (self.role) {
            .client => .client,
            .server => .server,
        };
        return exporter.deriveSrtpSessionKeys(
            self.allocator,
            dtls_role,
            &self.master_secret,
            cipher_suite,
            self.client_random,
            self.server_random,
            profile_id,
            self.expected_peer_fingerprint,
        );
    }

    /// Encrypts one DTLS application-data record in the established epoch.
    /// The caller owns the returned datagram and must free it with `allocator`.
    pub fn protectApplicationData(
        self: *DtlsHandshake,
        allocator: std.mem.Allocator,
        plaintext: []const u8,
    ) DtlsHandshakeError![]u8 {
        const application_data_allowed =
            self.state == .established or
            (self.state != .failed and
                self.renegotiating and
                !self.local_ccs_sent);
        if (!application_data_allowed) return error.HandshakeNotEstablished;
        if (self.send_epoch == 0 or self.send_epoch >= max_record_epochs) {
            return error.InvalidState;
        }
        const send = if (self.send_cipher) |*value| value else return error.InvalidState;
        if (plaintext.len > cipher.maxPlaintextLength(send.algorithm)) {
            return error.PlaintextTooLarge;
        }
        const sequence = try self.allocateRecordSequence(@intCast(self.send_epoch));
        return send.protectRecord(
            allocator,
            .{
                .content_type = .application_data,
                .version = .dtls_1_2,
                .epoch = self.send_epoch,
                .sequence_number = sequence,
            },
            plaintext,
        );
    }

    fn consumeRecord(
        self: *DtlsHandshake,
        record: *const dtls.Record,
        outbound: *OutboundBuilder,
        retransmit_requested: *bool,
        application_data: *?[]u8,
    ) DtlsHandshakeError!void {
        if (record.epoch < self.receive_epoch) {
            if (record.content_type == .handshake or
                record.content_type == .change_cipher_spec)
            {
                retransmit_requested.* = true;
            }
            return;
        }
        if (record.epoch > self.receive_epoch) return error.UnexpectedEpoch;

        switch (record.content_type) {
            .change_cipher_spec => try self.handleChangeCipherSpec(record, retransmit_requested),
            .alert => try self.handleAlertRecord(record),
            .handshake => try self.handleHandshakeRecord(record, outbound, retransmit_requested),
            .application_data => try self.handleApplicationDataRecord(
                record,
                application_data,
            ),
            .heartbeat => return error.UnexpectedRecord,
        }
    }

    fn handleApplicationDataRecord(
        self: *DtlsHandshake,
        record: *const dtls.Record,
        application_data: *?[]u8,
    ) DtlsHandshakeError!void {
        const application_data_allowed =
            self.state == .established or
            (self.renegotiating and !self.peer_ccs_received);
        if (!application_data_allowed or
            self.receive_epoch == 0 or
            record.epoch != @as(u48, self.receive_epoch))
        {
            return error.UnexpectedRecord;
        }
        if (application_data.* != null) {
            return error.MultipleApplicationDataRecords;
        }
        if (!self.applicationSequenceAllowed(record.sequence_number)) return;
        const receive = if (self.receive_cipher) |*value| value else return error.UnexpectedEpoch;
        const plaintext = try receive.unprotectRecord(self.allocator, record.*);
        self.acceptApplicationSequence(record.sequence_number);
        application_data.* = plaintext;
    }

    fn applicationSequenceAllowed(
        self: *const DtlsHandshake,
        sequence: u48,
    ) bool {
        const highest = self.receive_application_highest orelse return true;
        if (sequence > highest) return true;
        const distance = highest - sequence;
        if (distance >= application_data_replay_window) return false;
        const bit: u64 = @as(u64, 1) << @intCast(distance);
        return (self.receive_application_bitmap & bit) == 0;
    }

    fn acceptApplicationSequence(
        self: *DtlsHandshake,
        sequence: u48,
    ) void {
        const highest = self.receive_application_highest orelse {
            self.receive_application_highest = sequence;
            self.receive_application_bitmap = 1;
            return;
        };
        if (sequence > highest) {
            const shift = sequence - highest;
            if (shift >= application_data_replay_window) {
                self.receive_application_bitmap = 1;
            } else {
                self.receive_application_bitmap =
                    (self.receive_application_bitmap << @intCast(shift)) | 1;
            }
            self.receive_application_highest = sequence;
            return;
        }
        const distance: u6 = @intCast(highest - sequence);
        self.receive_application_bitmap |= @as(u64, 1) << distance;
    }

    fn handleChangeCipherSpec(
        self: *DtlsHandshake,
        record: *const dtls.Record,
        retransmit_requested: *bool,
    ) DtlsHandshakeError!void {
        if (record.epoch != @as(u48, self.receive_epoch)) return error.UnexpectedEpoch;
        try handshake.parseChangeCipherSpec(record.fragment);
        if (self.peer_ccs_received) {
            retransmit_requested.* = true;
            return;
        }
        if (self.next_receive_cipher == null or
            self.receive_epoch + 1 >= max_record_epochs)
        {
            return error.UnexpectedMessage;
        }
        switch (self.role) {
            .client => {
                if (!self.local_ccs_sent or self.state != .client_wait_server_finished) {
                    return error.UnexpectedMessage;
                }
            },
            .server => {
                if (!self.server_got_client_key_exchange or
                    self.state != .server_wait_client_flight)
                {
                    return error.UnexpectedMessage;
                }
            },
        }
        if (self.receive_cipher) |*previous| previous.deinit();
        self.receive_cipher = self.next_receive_cipher;
        self.next_receive_cipher = null;
        self.receive_epoch += 1;
        self.peer_ccs_received = true;
        self.receive_application_highest = null;
        self.receive_application_bitmap = 0;
    }

    fn handleAlertRecord(
        self: *DtlsHandshake,
        record: *const dtls.Record,
    ) DtlsHandshakeError!void {
        var decrypted: ?[]u8 = null;
        defer if (decrypted) |bytes| self.allocator.free(bytes);
        const body = if (record.epoch == 0)
            record.fragment
        else if (record.epoch == @as(u48, self.receive_epoch)) blk: {
            const receive = if (self.receive_cipher) |*value|
                value
            else
                return error.UnexpectedEpoch;
            decrypted = try receive.unprotectRecord(self.allocator, record.*);
            break :blk decrypted.?;
        } else {
            return error.UnexpectedEpoch;
        };
        const alert = try handshake.parseAlert(body);
        self.peer_alert = alert;
        self.state = .failed;
        if (alert.level == .warning and alert.description == .close_notify) {
            return error.PeerClosed;
        }
        return error.PeerAlert;
    }

    fn handleHandshakeRecord(
        self: *DtlsHandshake,
        record: *const dtls.Record,
        outbound: *OutboundBuilder,
        retransmit_requested: *bool,
    ) DtlsHandshakeError!void {
        var decrypted: ?[]u8 = null;
        defer if (decrypted) |bytes| self.allocator.free(bytes);
        const payload = if (record.epoch == 0)
            record.fragment
        else if (record.epoch == @as(u48, self.receive_epoch)) blk: {
            const receive = if (self.receive_cipher) |*value|
                value
            else
                return error.UnexpectedEpoch;
            decrypted = try receive.unprotectRecord(self.allocator, record.*);
            break :blk decrypted.?;
        } else {
            return error.UnexpectedEpoch;
        };

        var iterator = dtls.HandshakeFragmentIterator.init(payload);
        while (try iterator.next()) |fragment| {
            const completed = try self.reassembler.pushFragment(fragment);
            if (completed) |completed_value| {
                var message = completed_value;
                defer message.deinit(self.allocator);
                try self.handleCompletedMessage(
                    message.message_type,
                    message.message_seq,
                    message.body,
                    outbound,
                    retransmit_requested,
                );
            }
        }
    }

    fn handleCompletedMessage(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
        retransmit_requested: *bool,
    ) DtlsHandshakeError!void {
        if (self.role == .client and message_type == .hello_verify_request) {
            try self.handleHelloVerifyRequest(message_seq, body, outbound, retransmit_requested);
            return;
        }
        if (self.role == .server and message_type == .client_hello and
            self.state == .server_wait_client_hello)
        {
            try self.handleServerClientHello(message_seq, body, outbound);
            self.next_peer_sequence = try incrementSequence(message_seq);
            return;
        }
        if (self.role == .server and message_type == .client_hello and
            self.state == .established)
        {
            try self.handleServerRenegotiationClientHello(message_seq, body, outbound);
            self.next_peer_sequence = try incrementSequence(message_seq);
            return;
        }

        if (message_seq < self.next_peer_sequence) {
            retransmit_requested.* = true;
            return;
        }
        if (message_seq > self.next_peer_sequence) {
            try self.bufferMessage(message_type, message_seq, body);
            return;
        }

        try self.processOrderedMessage(message_type, message_seq, body, outbound);
        self.next_peer_sequence = try incrementSequence(self.next_peer_sequence);
        try self.drainBufferedMessages(outbound);
    }

    fn bufferMessage(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
    ) DtlsHandshakeError!void {
        var free_index: ?usize = null;
        for (&self.buffered, 0..) |*slot, index| {
            if (slot.*) |message| {
                if (message.message_seq != message_seq) continue;
                if (message.message_type != message_type or
                    !std.mem.eql(u8, message.body, body))
                {
                    return error.ConflictingMessage;
                }
                return;
            }
            if (free_index == null) free_index = index;
        }
        const index = free_index orelse return error.TooManyBufferedMessages;
        const copy = try self.allocator.dupe(u8, body);
        self.buffered[index] = .{
            .message_type = message_type,
            .message_seq = message_seq,
            .body = copy,
        };
    }

    fn drainBufferedMessages(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        while (true) {
            var found: ?usize = null;
            for (&self.buffered, 0..) |*slot, index| {
                if (slot.*) |message| {
                    if (message.message_seq == self.next_peer_sequence) {
                        found = index;
                        break;
                    }
                }
            }
            const index = found orelse break;
            const message = self.buffered[index].?;
            self.buffered[index] = null;
            defer self.allocator.free(message.body);
            try self.processOrderedMessage(
                message.message_type,
                message.message_seq,
                message.body,
                outbound,
            );
            self.next_peer_sequence = try incrementSequence(self.next_peer_sequence);
        }
    }

    fn handleHelloVerifyRequest(
        self: *DtlsHandshake,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
        retransmit_requested: *bool,
    ) DtlsHandshakeError!void {
        const request = try handshake.parseHelloVerifyRequest(body);
        switch (self.state) {
            .client_wait_hello_verify, .client_wait_server_flight => {},
            .client_wait_server_finished, .established => {
                retransmit_requested.* = true;
                return;
            },
            else => return error.UnexpectedMessage,
        }

        if (self.client_hello_cookie_sent and
            self.client_cookie_length == request.cookie.len and
            std.mem.eql(
                u8,
                self.client_cookie[0..self.client_cookie_length],
                request.cookie,
            ))
        {
            retransmit_requested.* = true;
            return;
        }
        if (request.cookie.len > self.client_cookie.len) return error.InvalidCookie;
        @memcpy(self.client_cookie[0..request.cookie.len], request.cookie);
        self.client_cookie_length = request.cookie.len;
        self.client_hello_cookie_sent = true;
        self.resetTranscript();

        const hello_body = try self.buildClientHello(
            self.client_cookie[0..self.client_cookie_length],
        );
        defer self.allocator.free(hello_body);
        const send_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .client_hello,
            send_sequence,
            hello_body,
        );
        try self.updateTranscript(.client_hello, send_sequence, hello_body);
        self.state = .client_wait_server_flight;
        self.next_peer_sequence = try incrementSequence(message_seq);
    }

    fn handleServerRenegotiationClientHello(
        self: *DtlsHandshake,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        var renegotiation = self.renegotiation orelse
            return error.RenegotiationUnsupported;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&renegotiation));
        if (self.send_epoch == 0 or self.receive_epoch == 0 or
            self.send_epoch + 1 >= max_record_epochs or
            self.receive_epoch + 1 >= max_record_epochs)
        {
            return error.RenegotiationLimit;
        }
        try self.beginRenegotiation(&renegotiation);
        try self.handleServerClientHello(message_seq, body, outbound);
    }

    fn handleServerClientHello(
        self: *DtlsHandshake,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        const client = try handshake.parseClientHello(body);
        if (client.client_version != .dtls_1_2) return error.UnsupportedVersion;

        const hello_config: hello.Config = .{
            .cookie_secret = self.cookie_secret,
            .server_random = self.server_random,
            .cipher_suites = self.cipherSuites(),
            .srtp_profiles = self.srtpProfiles(),
            .require_extended_master_secret = self.require_extended_master_secret,
            .require_use_srtp = true,
            .renegotiation_client_verify_data = if (self.renegotiating)
                self.client_finished_verify_data
            else
                null,
            .renegotiation_server_verify_data = if (self.renegotiating)
                self.server_finished_verify_data
            else
                null,
        };
        var negotiator = try hello.DtlsHelloNegotiator.init(self.allocator, hello_config);
        defer negotiator.deinit();
        var outcome = try negotiator.handleClientHello(body, self.peerContext());
        defer outcome.deinit(self.allocator);

        switch (outcome) {
            .hello_verify_request => |request| {
                self.next_send_sequence = 0;
                const send_sequence = try self.allocateHandshakeSequence();
                try self.appendHandshakeMessage(
                    outbound,
                    .hello_verify_request,
                    send_sequence,
                    request.body,
                );
                self.state = .server_wait_client_hello;
            },
            .server_hello => |selected| {
                self.client_random = client.random;
                self.cipher_suite = selected.cipher_suite;
                self.hash_algorithm = try key_schedule.hashAlgorithmForCipherSuite(
                    selected.cipher_suite,
                );
                self.srtp_profile = selected.srtp_profile orelse return error.MissingUseSrtp;
                _ = try exporter.protectionProfileFromId(self.srtp_profile.?);
                self.extended_master_secret = selected.extended_master_secret;
                try self.updateTranscript(.client_hello, message_seq, body);
                try self.buildServerFlight(outbound, selected.body);
                self.state = .server_wait_client_flight;
            },
        }
    }

    fn processOrderedMessage(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        switch (self.role) {
            .client => try self.processClientMessage(
                message_type,
                message_seq,
                body,
                outbound,
            ),
            .server => try self.processServerMessage(
                message_type,
                message_seq,
                body,
                outbound,
            ),
        }
    }

    fn processClientMessage(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        switch (message_type) {
            .server_hello => {
                if (self.state != .client_wait_hello_verify and
                    self.state != .client_wait_server_flight)
                {
                    return error.UnexpectedMessage;
                }
                if (self.cipher_suite != null) return error.UnexpectedMessage;
                const server_hello = try handshake.parseServerHello(body);
                if (server_hello.server_version != .dtls_1_2) {
                    return error.UnsupportedVersion;
                }
                if (server_hello.session_id.len != 0 or
                    server_hello.compression_method != 0)
                {
                    return error.ProtocolViolation;
                }
                if (!containsU16(self.cipherSuites(), server_hello.cipher_suite)) {
                    return error.UnsupportedCipherSuite;
                }
                if (!isSupportedEcdsaSuite(server_hello.cipher_suite)) {
                    return error.UnsupportedCipherSuite;
                }
                const hash_algorithm = try key_schedule.hashAlgorithmForCipherSuite(
                    server_hello.cipher_suite,
                );
                _ = try cipher.cipherAlgorithm(server_hello.cipher_suite);

                var selected_srtp: ?u16 = null;
                var server_ems = false;
                var secure_renegotiation = false;
                var extensions = server_hello.extensionIterator();
                while (try extensions.next()) |extension| {
                    switch (extension.type) {
                        handshake.extension_use_srtp => {
                            const use_srtp = try handshake.parseUseSrtpData(extension.data);
                            if (use_srtp.profiles.len != 2 or use_srtp.mki.len != 0) {
                                return error.InvalidExtension;
                            }
                            const profile = std.mem.readInt(
                                u16,
                                use_srtp.profiles[0..2],
                                .big,
                            );
                            if (!containsU16(self.srtpProfiles(), profile)) {
                                return error.NoSharedSrtpProfile;
                            }
                            _ = try exporter.protectionProfileFromId(profile);
                            selected_srtp = profile;
                        },
                        handshake.extension_extended_master_secret => {
                            try handshake.parseExtendedMasterSecret(extension.data);
                            if (!self.require_extended_master_secret) {
                                return error.InvalidExtension;
                            }
                            server_ems = true;
                        },
                        handshake.extension_renegotiation_info => {
                            if (self.renegotiating) {
                                if (extension.data.len != 25 or extension.data[0] != 24 or
                                    !std.mem.eql(
                                        u8,
                                        extension.data[1..13],
                                        &self.client_finished_verify_data,
                                    ) or
                                    !std.mem.eql(
                                        u8,
                                        extension.data[13..25],
                                        &self.server_finished_verify_data,
                                    ))
                                {
                                    return error.InvalidExtension;
                                }
                            } else if (extension.data.len != 1 or extension.data[0] != 0) {
                                return error.InvalidExtension;
                            }
                            secure_renegotiation = true;
                        },
                        else => {},
                    }
                }
                if (selected_srtp == null) return error.MissingUseSrtp;
                if (self.require_extended_master_secret and !server_ems) {
                    return error.ExtendedMasterSecretRequired;
                }
                if (self.renegotiating and !secure_renegotiation) {
                    return error.InvalidExtension;
                }

                self.server_random = server_hello.random;
                self.cipher_suite = server_hello.cipher_suite;
                self.hash_algorithm = hash_algorithm;
                self.srtp_profile = selected_srtp.?;
                self.extended_master_secret = server_ems;
                self.state = .client_wait_server_flight;
                try self.updateTranscript(.server_hello, message_seq, body);
            },
            .certificate => {
                if (self.state != .client_wait_server_flight or self.cipher_suite == null) {
                    return error.UnexpectedMessage;
                }
                if (self.has_peer_certificate) return error.UnexpectedMessage;
                const parsed = try self.validatePeerCertificate(body);
                self.peer_public_key = parsed.public_key;
                self.peer_fingerprint = parsed.fingerprint;
                self.has_peer_certificate = true;
                try self.updateTranscript(.certificate, message_seq, body);
            },
            .server_key_exchange => {
                if (self.state != .client_wait_server_flight or
                    !self.has_peer_certificate or self.has_pre_master_secret)
                {
                    return error.UnexpectedMessage;
                }
                try ecdhe.verifyServerKeyExchange(
                    self.client_random,
                    self.server_random,
                    body,
                    self.peer_public_key[0..],
                );
                const exchange = try handshake.parseServerKeyExchange(body);
                var shared_secret = try ecdhe.computeSharedSecret(
                    &self.ephemeral.secret_key,
                    exchange.public_key,
                );
                defer std.crypto.secureZero(u8, &shared_secret);
                self.pre_master_secret = shared_secret;
                self.has_pre_master_secret = true;
                try self.updateTranscript(.server_key_exchange, message_seq, body);
            },
            .certificate_request => {
                if (self.state != .client_wait_server_flight) {
                    return error.UnexpectedMessage;
                }
                if (self.peer_requested_certificate) return error.UnexpectedMessage;
                const request = try handshake.parseCertificateRequest(body);
                if (!request.containsCertificateType(
                    handshake.client_certificate_type_ecdsa_sign,
                ) or !request.containsSignatureAlgorithm(
                    handshake.signature_hash_ecdsa_secp256r1_sha256,
                )) {
                    return error.UnsupportedCertificateRequest;
                }
                self.peer_requested_certificate = true;
                try self.updateTranscript(.certificate_request, message_seq, body);
            },
            .server_hello_done => {
                if (self.state != .client_wait_server_flight or
                    !self.has_peer_certificate or !self.has_pre_master_secret)
                {
                    return error.UnexpectedMessage;
                }
                try handshake.parseServerHelloDone(body);
                try self.updateTranscript(.server_hello_done, message_seq, body);
                try self.buildClientFlight(outbound);
                self.state = .client_wait_server_finished;
            },
            .finished => {
                if (self.state != .client_wait_server_finished or
                    !self.has_master_secret or !self.peer_ccs_received or
                    self.receive_epoch == 0)
                {
                    return error.UnexpectedMessage;
                }
                const finished = try handshake.parseFinished(body);
                const digest = try self.negotiatedTranscriptDigest();
                if (!try key_schedule.verifyServerFinished(
                    &self.master_secret,
                    &digest,
                    finished.verify_data,
                )) {
                    return error.HandshakeVerificationFailed;
                }
                self.server_finished_verify_data =
                    finished.verify_data[0..key_schedule.finished_verify_data_length].*;
                try self.updateTranscript(.finished, message_seq, body);
                self.state = .established;
                if (self.renegotiating) self.renegotiating = false;
            },
            else => return error.UnexpectedMessage,
        }
    }

    fn processServerMessage(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        switch (message_type) {
            .certificate => {
                if (self.state != .server_wait_client_flight or
                    !self.require_client_certificate or self.server_got_client_certificate)
                {
                    return error.UnexpectedMessage;
                }
                const parsed = try self.validatePeerCertificate(body);
                self.peer_public_key = parsed.public_key;
                self.peer_fingerprint = parsed.fingerprint;
                self.has_peer_certificate = true;
                self.server_got_client_certificate = true;
                try self.updateTranscript(.certificate, message_seq, body);
            },
            .client_key_exchange => {
                if (self.state != .server_wait_client_flight or
                    self.server_got_client_key_exchange)
                {
                    return error.UnexpectedMessage;
                }
                const exchange = try handshake.parseClientKeyExchange(body);
                var shared_secret = try ecdhe.computeSharedSecret(
                    &self.ephemeral.secret_key,
                    exchange.public_key,
                );
                defer std.crypto.secureZero(u8, &shared_secret);
                self.pre_master_secret = shared_secret;
                self.has_pre_master_secret = true;
                self.server_got_client_key_exchange = true;
                try self.updateTranscript(.client_key_exchange, message_seq, body);
                try self.deriveMasterSecretAndCiphers();
            },
            .certificate_verify => {
                if (self.state != .server_wait_client_flight or
                    !self.require_client_certificate or
                    !self.server_got_client_certificate or
                    !self.server_got_client_key_exchange or
                    self.server_got_certificate_verify)
                {
                    return error.UnexpectedMessage;
                }
                const transcript_hash = self.sha256TranscriptDigest();
                try ecdhe.verifyCertificateVerify(
                    transcript_hash,
                    body,
                    self.peer_public_key[0..],
                );
                self.server_got_certificate_verify = true;
                try self.updateTranscript(.certificate_verify, message_seq, body);
            },
            .finished => {
                if (self.state != .server_wait_client_flight or
                    !self.has_master_secret or !self.peer_ccs_received or
                    self.receive_epoch == 0)
                {
                    return error.UnexpectedMessage;
                }
                if (self.require_client_certificate and
                    (!self.server_got_client_certificate or
                        !self.server_got_certificate_verify))
                {
                    return error.UnexpectedMessage;
                }
                const finished = try handshake.parseFinished(body);
                const digest = try self.negotiatedTranscriptDigest();
                if (!try key_schedule.verifyClientFinished(
                    &self.master_secret,
                    &digest,
                    finished.verify_data,
                )) {
                    return error.HandshakeVerificationFailed;
                }
                self.client_finished_verify_data =
                    finished.verify_data[0..key_schedule.finished_verify_data_length].*;
                try self.updateTranscript(.finished, message_seq, body);
                try self.buildServerFinalFlight(outbound);
                self.state = .established;
                if (self.renegotiating) self.renegotiating = false;
            },
            else => return error.UnexpectedMessage,
        }
    }

    fn buildClientHello(
        self: *const DtlsHandshake,
        cookie: []const u8,
    ) DtlsHandshakeError![]u8 {
        const use_srtp = try handshake.encodeUseSrtpData(
            self.allocator,
            self.srtpProfiles(),
            &.{},
        );
        defer self.allocator.free(use_srtp);

        const empty = [_]u8{};
        var renegotiation_buffer: [1 + key_schedule.finished_verify_data_length]u8 = undefined;
        var renegotiation: []const u8 = undefined;
        if (self.renegotiating) {
            renegotiation_buffer[0] = key_schedule.finished_verify_data_length;
            @memcpy(
                renegotiation_buffer[1..],
                &self.client_finished_verify_data,
            );
            renegotiation = &renegotiation_buffer;
        } else {
            renegotiation_buffer[0] = 0;
            renegotiation = renegotiation_buffer[0..1];
        }
        const supported_groups = [_]u8{ 0x00, 0x02, 0x00, 0x17 };
        const point_formats = [_]u8{ 0x01, 0x00 };
        const signature_algorithms = [_]u8{ 0x00, 0x02, 0x04, 0x03 };

        var extensions: [6]handshake.Extension = undefined;
        var count: usize = 0;
        extensions[count] = .{ .type = handshake.extension_use_srtp, .data = use_srtp };
        count += 1;
        if (self.require_extended_master_secret) {
            extensions[count] = .{
                .type = handshake.extension_extended_master_secret,
                .data = &empty,
            };
            count += 1;
        }
        extensions[count] = .{
            .type = handshake.extension_renegotiation_info,
            .data = renegotiation,
        };
        count += 1;
        extensions[count] = .{
            .type = handshake.extension_supported_groups,
            .data = &supported_groups,
        };
        count += 1;
        extensions[count] = .{
            .type = handshake.extension_ec_point_formats,
            .data = &point_formats,
        };
        count += 1;
        extensions[count] = .{
            .type = handshake.extension_signature_algorithms,
            .data = &signature_algorithms,
        };
        count += 1;

        return handshake.encodeClientHello(self.allocator, .{
            .random = self.client_random,
            .cookie = cookie,
            .cipher_suites = self.cipherSuites(),
            .extensions = extensions[0..count],
        });
    }

    fn buildServerFlight(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
        server_hello_body: []const u8,
    ) DtlsHandshakeError!void {
        const hello_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .server_hello,
            hello_sequence,
            server_hello_body,
        );
        try self.updateTranscript(.server_hello, hello_sequence, server_hello_body);

        const certificates = [_][]const u8{self.local_certificate};
        const certificate_body = try handshake.encodeCertificateMessage(
            self.allocator,
            &certificates,
        );
        defer self.allocator.free(certificate_body);
        const certificate_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .certificate,
            certificate_sequence,
            certificate_body,
        );
        try self.updateTranscript(.certificate, certificate_sequence, certificate_body);

        const key_exchange_body = try ecdhe.signServerKeyExchange(
            self.allocator,
            &self.signing_key,
            self.client_random,
            self.server_random,
            &self.ephemeral.public_key,
            null,
        );
        defer self.allocator.free(key_exchange_body);
        const key_exchange_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .server_key_exchange,
            key_exchange_sequence,
            key_exchange_body,
        );
        try self.updateTranscript(
            .server_key_exchange,
            key_exchange_sequence,
            key_exchange_body,
        );

        if (self.require_client_certificate) {
            const certificate_types = [_]u8{handshake.client_certificate_type_ecdsa_sign};
            const signature_algorithms = [_]u16{
                handshake.signature_hash_ecdsa_secp256r1_sha256,
            };
            const request_body = try handshake.encodeCertificateRequest(
                self.allocator,
                .{
                    .certificate_types = &certificate_types,
                    .supported_signature_algorithms = &signature_algorithms,
                },
            );
            defer self.allocator.free(request_body);
            const request_sequence = try self.allocateHandshakeSequence();
            try self.appendHandshakeMessage(
                outbound,
                .certificate_request,
                request_sequence,
                request_body,
            );
            try self.updateTranscript(
                .certificate_request,
                request_sequence,
                request_body,
            );
        }

        const done_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .server_hello_done,
            done_sequence,
            &.{},
        );
        try self.updateTranscript(.server_hello_done, done_sequence, &.{});
    }

    fn buildClientFlight(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        if (self.peer_requested_certificate) {
            const certificates = [_][]const u8{self.local_certificate};
            const certificate_body = try handshake.encodeCertificateMessage(
                self.allocator,
                &certificates,
            );
            defer self.allocator.free(certificate_body);
            const certificate_sequence = try self.allocateHandshakeSequence();
            try self.appendHandshakeMessage(
                outbound,
                .certificate,
                certificate_sequence,
                certificate_body,
            );
            try self.updateTranscript(
                .certificate,
                certificate_sequence,
                certificate_body,
            );
        }

        const key_exchange_body = try handshake.encodeClientKeyExchange(
            self.allocator,
            &self.ephemeral.public_key,
        );
        defer self.allocator.free(key_exchange_body);
        const key_exchange_sequence = try self.allocateHandshakeSequence();
        try self.appendHandshakeMessage(
            outbound,
            .client_key_exchange,
            key_exchange_sequence,
            key_exchange_body,
        );
        try self.updateTranscript(
            .client_key_exchange,
            key_exchange_sequence,
            key_exchange_body,
        );
        try self.deriveMasterSecretAndCiphers();

        if (self.peer_requested_certificate) {
            const transcript_hash = self.sha256TranscriptDigest();
            const verify_body = try ecdhe.signCertificateVerify(
                self.allocator,
                &self.signing_key,
                transcript_hash,
                null,
            );
            defer self.allocator.free(verify_body);
            const verify_sequence = try self.allocateHandshakeSequence();
            try self.appendHandshakeMessage(
                outbound,
                .certificate_verify,
                verify_sequence,
                verify_body,
            );
            try self.updateTranscript(
                .certificate_verify,
                verify_sequence,
                verify_body,
            );
        }

        const digest = try self.negotiatedTranscriptDigest();
        const verify_data = try key_schedule.clientFinishedVerifyData(
            &self.master_secret,
            &digest,
        );
        self.client_finished_verify_data = verify_data;
        const finished_body = try handshake.encodeFinished(
            self.allocator,
            &verify_data,
        );
        defer self.allocator.free(finished_body);
        const finished_sequence = try self.allocateHandshakeSequence();
        try self.appendChangeCipherSpec(outbound);
        try self.appendHandshakeMessage(
            outbound,
            .finished,
            finished_sequence,
            finished_body,
        );
        try self.updateTranscript(.finished, finished_sequence, finished_body);
    }

    fn buildServerFinalFlight(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        const digest = try self.negotiatedTranscriptDigest();
        const verify_data = try key_schedule.serverFinishedVerifyData(
            &self.master_secret,
            &digest,
        );
        self.server_finished_verify_data = verify_data;
        const finished_body = try handshake.encodeFinished(
            self.allocator,
            &verify_data,
        );
        defer self.allocator.free(finished_body);
        const finished_sequence = try self.allocateHandshakeSequence();
        try self.appendChangeCipherSpec(outbound);
        try self.appendHandshakeMessage(
            outbound,
            .finished,
            finished_sequence,
            finished_body,
        );
        try self.updateTranscript(.finished, finished_sequence, finished_body);
    }

    fn deriveMasterSecretAndCiphers(self: *DtlsHandshake) DtlsHandshakeError!void {
        if (self.has_master_secret) return error.InvalidState;
        if (!self.has_pre_master_secret) return error.InvalidState;
        if (self.next_send_cipher != null or self.next_receive_cipher != null) {
            return error.InvalidState;
        }
        const cipher_suite = self.cipher_suite orelse return error.InvalidState;
        const hash_algorithm = self.hash_algorithm orelse return error.InvalidState;

        var master_secret = if (self.extended_master_secret) blk: {
            const session_hash = try self.negotiatedTranscriptDigest();
            break :blk try key_schedule.deriveExtendedMasterSecret(
                self.pre_master_secret[0..],
                &session_hash,
            );
        } else try key_schedule.deriveMasterSecret(
            self.pre_master_secret[0..],
            self.client_random,
            self.server_random,
            hash_algorithm,
        );
        defer std.crypto.secureZero(u8, &master_secret);
        self.master_secret = master_secret;
        self.has_master_secret = true;
        std.crypto.secureZero(u8, &self.pre_master_secret);
        self.has_pre_master_secret = false;

        var traffic_keys: key_schedule.TrafficKeys = undefined;
        defer traffic_keys.deinit();
        try key_schedule.deriveTrafficKeys(
            &self.master_secret,
            cipher_suite,
            self.client_random,
            self.server_random,
            &traffic_keys,
        );
        const send_direction: cipher.Direction = switch (self.role) {
            .client => .client_write,
            .server => .server_write,
        };
        const receive_direction: cipher.Direction = switch (self.role) {
            .client => .server_write,
            .server => .client_write,
        };
        self.next_send_cipher = try cipher.RecordCipher.fromTrafficKeys(
            &traffic_keys,
            send_direction,
        );
        self.next_receive_cipher = cipher.RecordCipher.fromTrafficKeys(
            &traffic_keys,
            receive_direction,
        ) catch |err| {
            self.next_send_cipher.?.deinit();
            self.next_send_cipher = null;
            return err;
        };
    }

    fn validatePeerCertificate(
        self: *const DtlsHandshake,
        body: []const u8,
    ) DtlsHandshakeError!x509.ParsedCertificate {
        const message = try handshake.parseCertificateMessage(body);
        var iterator = message.iterator();
        const certificate_der = (try iterator.next()) orelse return error.MissingCertificate;
        return x509.validateSelfSignedP256Certificate(certificate_der, .{
            .expected_fingerprint = self.expected_peer_fingerprint,
            .now_unix_seconds = self.now_unix_seconds,
        });
    }

    fn appendHandshakeMessage(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
    ) DtlsHandshakeError!void {
        if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
        if (body.len == 0) {
            const fragment = try dtls.encodeHandshakeFragment(self.allocator, .{
                .message_type = message_type,
                .message_length = 0,
                .message_seq = message_seq,
                .fragment_offset = 0,
                .body = &.{},
            });
            defer self.allocator.free(fragment);
            try self.appendRecord(outbound, .handshake, fragment);
            return;
        }

        var offset: usize = 0;
        while (offset < body.len) {
            const chunk_length = @min(max_fragment_body, body.len - offset);
            const fragment = try dtls.encodeHandshakeFragment(self.allocator, .{
                .message_type = message_type,
                .message_length = body.len,
                .message_seq = message_seq,
                .fragment_offset = offset,
                .body = body[offset..][0..chunk_length],
            });
            defer self.allocator.free(fragment);
            try self.appendRecord(outbound, .handshake, fragment);
            offset += chunk_length;
        }
    }

    fn appendChangeCipherSpec(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
    ) DtlsHandshakeError!void {
        if (self.next_send_cipher == null or
            self.send_epoch + 1 >= max_record_epochs)
        {
            return error.InvalidState;
        }
        try self.appendRecord(
            outbound,
            .change_cipher_spec,
            handshake.change_cipher_spec_body,
        );
        if (self.send_cipher) |*previous| previous.deinit();
        self.send_cipher = self.next_send_cipher;
        self.next_send_cipher = null;
        self.send_epoch += 1;
        self.local_ccs_sent = true;
    }

    fn appendRecord(
        self: *DtlsHandshake,
        outbound: *OutboundBuilder,
        content_type: dtls.ContentType,
        fragment: []const u8,
    ) DtlsHandshakeError!void {
        if (content_type == .change_cipher_spec) {
            const sequence = try self.allocateRecordSequence(@intCast(self.send_epoch));
            const wire = try dtls.encodeRecord(self.allocator, .{
                .content_type = content_type,
                .version = .dtls_1_2,
                .epoch = self.send_epoch,
                .sequence_number = sequence,
                .fragment = fragment,
            });
            defer self.allocator.free(wire);
            try outbound.append(wire);
            return;
        }
        if (self.send_epoch == 0) {
            const sequence = try self.allocateRecordSequence(0);
            const wire = try dtls.encodeRecord(self.allocator, .{
                .content_type = content_type,
                .version = .dtls_1_2,
                .epoch = 0,
                .sequence_number = sequence,
                .fragment = fragment,
            });
            defer self.allocator.free(wire);
            try outbound.append(wire);
            return;
        }
        if (self.send_epoch >= max_record_epochs) return error.InvalidState;
        const send = if (self.send_cipher) |*value| value else return error.InvalidState;
        const sequence = try self.allocateRecordSequence(@intCast(self.send_epoch));
        const wire = try send.protectRecord(
            self.allocator,
            .{
                .content_type = content_type,
                .version = .dtls_1_2,
                .epoch = self.send_epoch,
                .sequence_number = sequence,
            },
            fragment,
        );
        defer self.allocator.free(wire);
        try outbound.append(wire);
    }

    fn allocateHandshakeSequence(self: *DtlsHandshake) DtlsHandshakeError!u16 {
        const sequence = self.next_send_sequence;
        self.next_send_sequence = try incrementSequence(sequence);
        return sequence;
    }

    fn allocateRecordSequence(self: *DtlsHandshake, epoch: usize) DtlsHandshakeError!u48 {
        if (epoch >= self.send_record_sequence.len) return error.InvalidState;
        const sequence = self.send_record_sequence[epoch];
        if (sequence == std.math.maxInt(u48)) return error.SequenceNumberOverflow;
        self.send_record_sequence[epoch] = sequence + 1;
        return sequence;
    }

    fn updateTranscript(
        self: *DtlsHandshake,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
    ) DtlsHandshakeError!void {
        try self.transcript_sha256.updateHandshakeMessage(message_type, message_seq, body);
        try self.transcript_sha384.updateHandshakeMessage(message_type, message_seq, body);
    }

    fn resetTranscript(self: *DtlsHandshake) void {
        self.transcript_sha256 = key_schedule.TranscriptHasher.init(.sha256);
        self.transcript_sha384 = key_schedule.TranscriptHasher.init(.sha384);
    }

    fn negotiatedTranscriptDigest(
        self: *const DtlsHandshake,
    ) DtlsHandshakeError!key_schedule.Digest {
        const algorithm = self.hash_algorithm orelse return error.InvalidState;
        return switch (algorithm) {
            .sha256 => self.transcript_sha256.digest(),
            .sha384 => self.transcript_sha384.digest(),
        };
    }

    fn sha256TranscriptDigest(self: *const DtlsHandshake) [32]u8 {
        const digest = self.transcript_sha256.digest();
        return switch (digest) {
            .sha256 => |bytes| bytes,
            .sha384 => unreachable,
        };
    }

    fn rememberFlight(self: *DtlsHandshake, wire: []const u8) DtlsHandshakeError!void {
        const copy = try self.allocator.dupe(u8, wire);
        if (self.last_flight) |previous| self.allocator.free(previous);
        self.last_flight = copy;
    }

    fn duplicateLastFlight(self: *const DtlsHandshake) DtlsHandshakeError!?[]u8 {
        const flight = self.last_flight orelse return null;
        return try self.allocator.dupe(u8, flight);
    }

    fn cipherSuites(self: *const DtlsHandshake) []const u16 {
        return self.cipher_suites_storage[0..self.cipher_suite_count];
    }

    fn srtpProfiles(self: *const DtlsHandshake) []const u16 {
        return self.srtp_profiles_storage[0..self.srtp_profile_count];
    }

    fn peerContext(self: *const DtlsHandshake) []const u8 {
        return self.peer_context_storage[0..self.peer_context_length];
    }
};

fn incrementSequence(sequence: u16) DtlsHandshakeError!u16 {
    if (sequence == std.math.maxInt(u16)) return error.SequenceNumberOverflow;
    return sequence + 1;
}

fn containsU16(values: []const u16, needle: u16) bool {
    for (values) |value| {
        if (value == needle) return true;
    }
    return false;
}

fn isSupportedEcdsaSuite(cipher_suite: u16) bool {
    return cipher_suite == handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256 or
        cipher_suite == handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384 or
        cipher_suite == handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256;
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

const test_server_certificate_hex =
    "3082018b30820130a0030201020210111213141516171819" ++
    "1a1b1c1d1e1f20300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c5320536572" ++
    "7665723020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a0603550403" ++
    "0c13526976756c65742044544c5320536572766572305930" ++
    "1306072a8648ce3d020106082a8648ce3d03010703420004" ++
    "0a728e4994bcb73a1e7707cc829701acb4412f23b54927da" ++
    "5e418b77b744358dc5b830dcbab7a3368542c32132c72f69" ++
    "dc1ad76d65add821938634c4193a38d8a34e304c301d0603" ++
    "551d0e04160414ff01f201a1e54e92ebee3db9a3881ba7db" ++
    "a2fc27300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964" ++
    "300a06082a8648ce3d0403020349003046022100a54b41c1" ++
    "da5703edec49970bacf8ca07daeb8abc1ac0dd1bd1798d2d" ++
    "cae33d7002210094f4d5641f81f65f79a1150180f1981115" ++
    "c0135e9bc9f006ae041948a4fb3371";

const test_client_certificate_hex =
    "3082018b30820130a0030201020210212223242526272829" ++
    "2a2b2c2d2e2f30300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c5320436c69" ++
    "656e743020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a0603550403" ++
    "0c13526976756c65742044544c5320436c69656e74305930" ++
    "1306072a8648ce3d020106082a8648ce3d03010703420004" ++
    "89df94f4bc34823dc0e1113b42b4522890d48f1eb502ebc0" ++
    "ba0c0ebecefae5d502e737f3d869e7a90c651e991f15b3c2" ++
    "e746f8c8b5ae72b7111b975a248644f2a34e304c301d0603" ++
    "551d0e04160414dc5d801c5c548cdef7076e2563e197c4ad" ++
    "cf2fbb300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964" ++
    "300a06082a8648ce3d0403020349003046022100c3ce97a7" ++
    "8501f18d7e03d9118998741388d91432a3a8d4bf1159742c" ++
    "aef36c32022100f306143de56a09ea89f5ec1bc7d02df05e" ++
    "ebec01e84ccd7430d44cbffd44cded";

const test_server_private_key_hex =
    "3cd8a5f268b9811f488c3b91fac2d1676c2af8d40392f45a0634d1feb8c9230a";
const test_client_private_key_hex =
    "37fd07f82c6bb216effd1ec7eb644e299a5b5d0cf1066563e6196566507eca85";
const test_server_fingerprint_hex =
    "7e4903830ba7abd192bf828d60382db60e8b64ce9f22bb336c868c07a28e89f9";
const test_client_fingerprint_hex =
    "19a5d9ae2a23cc15ba4f59c6352738bfca352fbbe46ca3e0f1c911bd92fa28dc";
const test_now_unix_seconds: i64 = 1_800_000_000;

fn testSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| byte.* = start +% @as(u8, @intCast(index));
    return output;
}

fn decodeTestHex(buffer: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(buffer, hex) catch error.InvalidTestVector;
}

fn decodeTestFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    var buffer: [length]u8 = undefined;
    const decoded = try decodeTestHex(&buffer, hex);
    if (decoded.len != length) return error.InvalidTestVector;
    return buffer;
}

fn testFingerprint(hex: []const u8) !Fingerprint {
    return .{ .bytes = try decodeTestFixed(32, hex) };
}

fn expectSameDatagram(expected: []const u8, actual: ?[]const u8) !void {
    try std.testing.expect(actual != null);
    try std.testing.expectEqualSlices(u8, expected, actual.?);
}

fn reverseRecordOrder(input: []const u8, output: []u8) ![]u8 {
    var records: [16][]const u8 = undefined;
    var count: usize = 0;
    var iterator = try dtls.RecordIterator.init(input);
    while (try iterator.next()) |record| {
        if (count >= records.len) return error.TooManyRecords;
        const fragment_offset = @intFromPtr(record.fragment.ptr) - @intFromPtr(input.ptr);
        const start = fragment_offset - dtls.record_header_length;
        const end = fragment_offset + record.fragment.len;
        records[count] = input[start..end];
        count += 1;
    }
    var cursor: usize = 0;
    var index = count;
    while (index > 0) {
        index -= 1;
        const raw = records[index];
        if (output.len - cursor < raw.len) return error.NoSpaceLeft;
        @memcpy(output[cursor..][0..raw.len], raw);
        cursor += raw.len;
    }
    return output[0..cursor];
}

fn expectRecordEpochs(input: []const u8, expected: []const u16) !void {
    var iterator = try dtls.RecordIterator.init(input);
    var index: usize = 0;
    while (try iterator.next()) |record| {
        if (index >= expected.len) return error.TooManyRecords;
        try std.testing.expectEqual(expected[index], record.epoch);
        index += 1;
    }
    try std.testing.expectEqual(expected.len, index);
}

const TestHandshakePair = struct {
    server: DtlsHandshake,
    client: DtlsHandshake,

    fn deinit(self: *TestHandshakePair) void {
        self.client.deinit();
        self.server.deinit();
        self.* = undefined;
    }
};

fn completeTestHandshake(
    allocator: std.mem.Allocator,
    cipher_suite: u16,
    srtp_profile_id: u16,
    require_client_certificate: bool,
) !TestHandshakePair {
    var server_certificate_buffer: [512]u8 = undefined;
    var client_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const client_certificate = try decodeTestHex(
        &client_certificate_buffer,
        test_client_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_key = try decodeTestFixed(32, test_client_private_key_hex);
    const server_fingerprint = try testFingerprint(test_server_fingerprint_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{cipher_suite};
    const profiles = [_]u16{srtp_profile_id};

    var server = try DtlsHandshake.init(allocator, .{
        .role = .server,
        .local_random = testSequence(0x10, handshake.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = server_certificate,
        .local_private_key = server_key,
        .expected_peer_fingerprint = client_fingerprint,
        .require_client_certificate = require_client_certificate,
        .require_extended_master_secret = true,
        .peer_context = "rivulet-peer",
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0x90, handshake.random_length),
            .ephemeral_seed = testSequence(0xa0, 32),
        },
    });
    errdefer server.deinit();
    var client = try DtlsHandshake.init(allocator, .{
        .role = .client,
        .local_random = testSequence(0x20, handshake.random_length),
        .ephemeral_seed = testSequence(0x60, 32),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = client_certificate,
        .local_private_key = client_key,
        .expected_peer_fingerprint = server_fingerprint,
        .require_extended_master_secret = true,
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0xb0, handshake.random_length),
            .ephemeral_seed = testSequence(0xc0, 32),
        },
    });
    errdefer client.deinit();

    var server_start = try server.start();
    defer server_start.deinit(allocator);
    try std.testing.expect(server_start.datagram == null);
    var client_start = try client.start();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse return error.TestExpectedDatagram;

    var server_hvr = try server.handleDatagram(client_hello);
    defer server_hvr.deinit(allocator);
    const hvr = server_hvr.datagram orelse return error.TestExpectedDatagram;

    var client_second_hello = try client.handleDatagram(hvr);
    defer client_second_hello.deinit(allocator);
    const second_hello = client_second_hello.datagram orelse
        return error.TestExpectedDatagram;

    var server_flight_outcome = try server.handleDatagram(second_hello);
    defer server_flight_outcome.deinit(allocator);
    const server_flight = server_flight_outcome.datagram orelse
        return error.TestExpectedDatagram;

    var client_flight_outcome = try client.handleDatagram(server_flight);
    defer client_flight_outcome.deinit(allocator);
    const client_flight = client_flight_outcome.datagram orelse
        return error.TestExpectedDatagram;

    var server_finished_outcome = try server.handleDatagram(client_flight);
    defer server_finished_outcome.deinit(allocator);
    const server_finished = server_finished_outcome.datagram orelse
        return error.TestExpectedDatagram;
    try std.testing.expect(server_finished_outcome.completed);

    var client_done = try client.handleDatagram(server_finished);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.completed);
    try std.testing.expect(client_done.datagram == null);

    return .{ .server = server, .client = client };
}

fn expectSuccessfulHandshake(
    allocator: std.mem.Allocator,
    cipher_suite: u16,
    srtp_profile_id: u16,
    require_client_certificate: bool,
) !void {
    var pair = try completeTestHandshake(
        allocator,
        cipher_suite,
        srtp_profile_id,
        require_client_certificate,
    );
    defer pair.deinit();
    const server = &pair.server;
    const client = &pair.client;
    const server_fingerprint = try testFingerprint(test_server_fingerprint_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);

    try std.testing.expect(server.isEstablished());
    try std.testing.expect(client.isEstablished());
    try std.testing.expectEqual(State.established, server.currentState());
    try std.testing.expectEqual(State.established, client.currentState());
    try std.testing.expectEqual(@as(?u16, cipher_suite), server.selectedCipherSuite());
    try std.testing.expectEqual(@as(?u16, cipher_suite), client.selectedCipherSuite());
    try std.testing.expectEqual(@as(?u16, srtp_profile_id), server.selectedSrtpProfile());
    try std.testing.expectEqual(@as(?u16, srtp_profile_id), client.selectedSrtpProfile());
    try std.testing.expect(server.usesExtendedMasterSecret());
    try std.testing.expect(client.usesExtendedMasterSecret());
    try std.testing.expect(client.verifiedPeerFingerprint().?.eql(server_fingerprint));
    if (require_client_certificate) {
        try std.testing.expect(server.verifiedPeerFingerprint().?.eql(client_fingerprint));
    } else {
        try std.testing.expect(server.verifiedPeerFingerprint() == null);
    }

    var client_keys = try client.deriveSrtpSessionKeys();
    defer client_keys.deinit();
    var server_keys = try server.deriveSrtpSessionKeys();
    defer server_keys.deinit();
    try std.testing.expectEqualDeep(client_keys.srtp_send, server_keys.srtp_receive);
    try std.testing.expectEqualDeep(client_keys.srtp_receive, server_keys.srtp_send);
    try std.testing.expectEqualDeep(client_keys.srtcp_send, server_keys.srtcp_receive);
    try std.testing.expectEqualDeep(client_keys.srtcp_receive, server_keys.srtcp_send);
    try std.testing.expect(client_keys.remote_fingerprint.eql(server_fingerprint));
    try std.testing.expect(server_keys.remote_fingerprint.eql(client_fingerprint));

    var client_export: [32]u8 = undefined;
    var server_export: [32]u8 = undefined;
    try client.exportKeyingMaterial(
        "EXTRACTOR-rivulet-test",
        "handshake",
        &client_export,
    );
    try server.exportKeyingMaterial(
        "EXTRACTOR-rivulet-test",
        "handshake",
        &server_export,
    );
    try std.testing.expectEqualSlices(u8, &client_export, &server_export);
}

test "DTLS 1.2 secure renegotiation rotates epoch and application keys" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var pair = try completeTestHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.srtp_profile_aes_128_gcm,
        true,
    );
    defer pair.deinit();

    var before_keys = try pair.client.deriveSrtpSessionKeys();
    defer before_keys.deinit();
    const before_salt = before_keys.srtp_send.salt;
    const pre_renegotiation_record = try pair.server.protectApplicationData(
        allocator,
        "pre-renegotiation",
    );
    defer allocator.free(pre_renegotiation_record);

    var client_start = try pair.client.startRenegotiation();
    defer client_start.deinit(allocator);
    try std.testing.expect(!client_start.completed);
    try std.testing.expect(!client_start.renegotiated);
    const client_hello = client_start.datagram orelse
        return error.TestExpectedDatagram;

    var server_hvr = try pair.server.handleDatagram(client_hello);
    defer server_hvr.deinit(allocator);
    try std.testing.expect(!server_hvr.completed);
    try std.testing.expect(!server_hvr.renegotiated);
    try std.testing.expect(pair.server.isRenegotiating());
    const hvr = server_hvr.datagram orelse return error.TestExpectedDatagram;

    const during_renegotiation_record = try pair.client.protectApplicationData(
        allocator,
        "application data during renegotiation",
    );
    defer allocator.free(during_renegotiation_record);
    const parsed_during = try dtls.parseExactRecord(during_renegotiation_record);
    try std.testing.expectEqual(@as(u16, 1), parsed_during.epoch);
    var during_outcome = try pair.server.handleDatagram(during_renegotiation_record);
    defer during_outcome.deinit(allocator);
    try std.testing.expect(during_outcome.application_data != null);
    try std.testing.expectEqualStrings(
        "application data during renegotiation",
        during_outcome.application_data.?,
    );
    try std.testing.expect(pair.server.isRenegotiating());

    var client_second_hello = try pair.client.handleDatagram(hvr);
    defer client_second_hello.deinit(allocator);
    const second_hello = client_second_hello.datagram orelse
        return error.TestExpectedDatagram;

    var server_flight = try pair.server.handleDatagram(second_hello);
    defer server_flight.deinit(allocator);
    const server_flight_wire = server_flight.datagram orelse
        return error.TestExpectedDatagram;

    var client_flight = try pair.client.handleDatagram(server_flight_wire);
    defer client_flight.deinit(allocator);
    const client_flight_wire = client_flight.datagram orelse
        return error.TestExpectedDatagram;

    var server_done = try pair.server.handleDatagram(client_flight_wire);
    defer server_done.deinit(allocator);
    try std.testing.expect(server_done.completed);
    try std.testing.expect(server_done.renegotiated);
    const server_done_wire = server_done.datagram orelse
        return error.TestExpectedDatagram;

    var client_done = try pair.client.handleDatagram(server_done_wire);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.completed);
    try std.testing.expect(client_done.renegotiated);
    try std.testing.expect(client_done.datagram == null);

    var after_keys = try pair.client.deriveSrtpSessionKeys();
    defer after_keys.deinit();
    try std.testing.expect(!std.mem.eql(
        u8,
        &before_salt,
        &after_keys.srtp_send.salt,
    ));
    try std.testing.expect(!std.mem.eql(
        u8,
        std.mem.asBytes(&before_keys.srtp_send.key),
        std.mem.asBytes(&after_keys.srtp_send.key),
    ));

    const post_renegotiation_record = try pair.server.protectApplicationData(
        allocator,
        "post-renegotiation",
    );
    defer allocator.free(post_renegotiation_record);
    const parsed_post = try dtls.parseExactRecord(post_renegotiation_record);
    try std.testing.expectEqual(dtls.ContentType.application_data, parsed_post.content_type);
    try std.testing.expectEqual(@as(u16, 2), parsed_post.epoch);
    try std.testing.expectEqual(@as(u48, 1), parsed_post.sequence_number);
    var post_outcome = try pair.client.handleDatagram(post_renegotiation_record);
    defer post_outcome.deinit(allocator);
    try std.testing.expect(post_outcome.application_data != null);
    try std.testing.expectEqualStrings(
        "post-renegotiation",
        post_outcome.application_data.?,
    );

    var old_epoch_outcome = try pair.client.handleDatagram(pre_renegotiation_record);
    defer old_epoch_outcome.deinit(allocator);
    try std.testing.expect(old_epoch_outcome.application_data == null);
    try std.testing.expect(old_epoch_outcome.datagram == null);
    try std.testing.expect(pair.client.isEstablished());
    try std.testing.expect(!pair.client.isRenegotiating());
    try std.testing.expectError(
        error.RenegotiationUnsupported,
        pair.client.startRenegotiation(),
    );
    try std.testing.expect(pair.client.isEstablished());
}

test "DTLS 1.2 application data round trips for all WebRTC AEAD profiles" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();
    const cases = [_]struct {
        cipher_suite: u16,
        srtp_profile: u16,
    }{
        .{
            .cipher_suite = handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            .srtp_profile = handshake.srtp_profile_aes_128_gcm,
        },
        .{
            .cipher_suite = handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
            .srtp_profile = handshake.srtp_profile_aes_256_gcm,
        },
        .{
            .cipher_suite = handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
            .srtp_profile = handshake.srtp_profile_aes_256_gcm,
        },
    };

    for (cases) |case| {
        var pair = try completeTestHandshake(
            allocator,
            case.cipher_suite,
            case.srtp_profile,
            true,
        );
        defer pair.deinit();

        const server_message = try pair.server.protectApplicationData(
            allocator,
            "server application data",
        );
        defer allocator.free(server_message);
        const server_record = try dtls.parseExactRecord(server_message);
        try std.testing.expectEqual(
            dtls.ContentType.application_data,
            server_record.content_type,
        );
        try std.testing.expectEqual(@as(u16, 1), server_record.epoch);
        try std.testing.expectEqual(@as(u48, 1), server_record.sequence_number);

        var received = try pair.client.handleDatagram(server_message);
        defer received.deinit(allocator);
        try std.testing.expect(received.datagram == null);
        try std.testing.expect(received.completed);
        try std.testing.expect(received.application_data != null);
        try std.testing.expectEqualStrings(
            "server application data",
            received.application_data.?,
        );

        const client_message = try pair.client.protectApplicationData(
            allocator,
            "client application data",
        );
        defer allocator.free(client_message);
        const client_record = try dtls.parseExactRecord(client_message);
        try std.testing.expectEqual(@as(u48, 1), client_record.sequence_number);

        var reverse = try pair.server.handleDatagram(client_message);
        defer reverse.deinit(allocator);
        try std.testing.expect(reverse.application_data != null);
        try std.testing.expectEqualStrings(
            "client application data",
            reverse.application_data.?,
        );
    }
}

test "DTLS 1.2 application data enforces replay window and authentication" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var pair = try completeTestHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.srtp_profile_aes_128_gcm,
        true,
    );
    defer pair.deinit();

    const first = try pair.server.protectApplicationData(allocator, "first");
    defer allocator.free(first);
    var first_outcome = try pair.client.handleDatagram(first);
    defer first_outcome.deinit(allocator);
    try std.testing.expectEqualStrings("first", first_outcome.application_data.?);

    var first_replay = try pair.client.handleDatagram(first);
    defer first_replay.deinit(allocator);
    try std.testing.expect(first_replay.application_data == null);
    try std.testing.expect(first_replay.datagram == null);
    try std.testing.expect(pair.client.isEstablished());

    const second = try pair.server.protectApplicationData(allocator, "second");
    defer allocator.free(second);
    const third = try pair.server.protectApplicationData(allocator, "third");
    defer allocator.free(third);
    var third_outcome = try pair.client.handleDatagram(third);
    defer third_outcome.deinit(allocator);
    try std.testing.expectEqualStrings("third", third_outcome.application_data.?);
    var second_outcome = try pair.client.handleDatagram(second);
    defer second_outcome.deinit(allocator);
    try std.testing.expectEqualStrings("second", second_outcome.application_data.?);
    var second_replay = try pair.client.handleDatagram(second);
    defer second_replay.deinit(allocator);
    try std.testing.expect(second_replay.application_data == null);

    const outside = try pair.server.protectApplicationData(allocator, "outside");
    defer allocator.free(outside);
    const inside = try pair.server.protectApplicationData(allocator, "inside");
    defer allocator.free(inside);
    var highest_record: ?[]u8 = null;
    defer if (highest_record) |bytes| allocator.free(bytes);
    for (0..63) |index| {
        const record = try pair.server.protectApplicationData(allocator, "fill");
        if (index == 62) {
            highest_record = record;
        } else {
            allocator.free(record);
        }
    }
    const highest = highest_record.?;
    highest_record = null;
    defer allocator.free(highest);
    const highest_record_parsed = try dtls.parseExactRecord(highest);
    try std.testing.expectEqual(@as(u48, 68), highest_record_parsed.sequence_number);

    var highest_outcome = try pair.client.handleDatagram(highest);
    defer highest_outcome.deinit(allocator);
    try std.testing.expectEqualStrings("fill", highest_outcome.application_data.?);
    var outside_outcome = try pair.client.handleDatagram(outside);
    defer outside_outcome.deinit(allocator);
    try std.testing.expect(outside_outcome.application_data == null);
    var inside_outcome = try pair.client.handleDatagram(inside);
    defer inside_outcome.deinit(allocator);
    try std.testing.expectEqualStrings("inside", inside_outcome.application_data.?);

    const authenticated = try pair.server.protectApplicationData(
        allocator,
        "authenticated",
    );
    defer allocator.free(authenticated);
    const tampered = try allocator.dupe(u8, authenticated);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        pair.client.handleDatagram(tampered),
    );
    try std.testing.expectEqual(State.failed, pair.client.currentState());
}

test "DTLS 1.2 application data limits one record per datagram" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var pair = try completeTestHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.srtp_profile_aes_128_gcm,
        true,
    );
    defer pair.deinit();
    const first = try pair.server.protectApplicationData(allocator, "first");
    defer allocator.free(first);
    const second = try pair.server.protectApplicationData(allocator, "second");
    defer allocator.free(second);
    const combined = try allocator.alloc(u8, first.len + second.len);
    defer allocator.free(combined);
    @memcpy(combined[0..first.len], first);
    @memcpy(combined[first.len..], second);

    try std.testing.expectError(
        error.MultipleApplicationDataRecords,
        pair.client.handleDatagram(combined),
    );
    try std.testing.expectEqual(State.failed, pair.client.currentState());
}

test "DTLS 1.2 application data enforces plaintext record bounds" {
    const allocator = std.testing.allocator;
    var pair = try completeTestHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.srtp_profile_aes_128_gcm,
        true,
    );
    defer pair.deinit();
    const algorithm = try cipher.cipherAlgorithm(
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    );
    const oversized = try allocator.alloc(u8, cipher.maxPlaintextLength(algorithm) + 1);
    defer allocator.free(oversized);
    @memset(oversized, 0x5a);
    try std.testing.expectError(
        error.PlaintextTooLarge,
        pair.server.protectApplicationData(allocator, oversized),
    );

    const bounded = try pair.server.protectApplicationData(allocator, "bounded");
    defer allocator.free(bounded);
    const record = try dtls.parseExactRecord(bounded);
    try std.testing.expectEqual(@as(u48, 1), record.sequence_number);
}

test "DTLS 1.2 handshake completes for all WebRTC AEAD profiles" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    try expectSuccessfulHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.srtp_profile_aes_128_gcm,
        true,
    );
    try expectSuccessfulHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
        handshake.srtp_profile_aes_256_gcm,
        true,
    );
    try expectSuccessfulHandshake(
        allocator,
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        handshake.srtp_profile_aes_256_gcm,
        false,
    );
}

test "DTLS 1.2 handshake retransmits flights and buffers reordered records" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var server_certificate_buffer: [512]u8 = undefined;
    var client_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const client_certificate = try decodeTestHex(
        &client_certificate_buffer,
        test_client_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_key = try decodeTestFixed(32, test_client_private_key_hex);
    const server_fingerprint = try testFingerprint(test_server_fingerprint_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{handshake.srtp_profile_aes_128_gcm};

    var server = try DtlsHandshake.init(allocator, .{
        .role = .server,
        .local_random = testSequence(0x10, handshake.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = server_certificate,
        .local_private_key = server_key,
        .expected_peer_fingerprint = client_fingerprint,
        .peer_context = "rivulet-peer",
        .now_unix_seconds = test_now_unix_seconds,
    });
    defer server.deinit();
    var client = try DtlsHandshake.init(allocator, .{
        .role = .client,
        .local_random = testSequence(0x20, handshake.random_length),
        .ephemeral_seed = testSequence(0x60, 32),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = client_certificate,
        .local_private_key = client_key,
        .expected_peer_fingerprint = server_fingerprint,
        .now_unix_seconds = test_now_unix_seconds,
    });
    defer client.deinit();

    var server_start = try server.start();
    defer server_start.deinit(allocator);
    var client_start = try client.start();
    defer client_start.deinit(allocator);
    var hvr_outcome = try server.handleDatagram(client_start.datagram.?);
    defer hvr_outcome.deinit(allocator);
    const hvr = hvr_outcome.datagram.?;
    const hvr_retry = (try server.retransmit()) orelse return error.TestExpectedDatagram;
    defer allocator.free(hvr_retry);
    try std.testing.expectEqualSlices(u8, hvr, hvr_retry);
    var second_hello_outcome = try client.handleDatagram(hvr_outcome.datagram.?);
    defer second_hello_outcome.deinit(allocator);
    const second_hello = second_hello_outcome.datagram.?;
    var server_flight_outcome = try server.handleDatagram(second_hello);
    defer server_flight_outcome.deinit(allocator);
    const server_flight = server_flight_outcome.datagram.?;

    const server_flight_retry = (try server.retransmit()) orelse
        return error.TestExpectedDatagram;
    defer allocator.free(server_flight_retry);
    try std.testing.expectEqualSlices(u8, server_flight, server_flight_retry);
    var duplicate_hello_outcome = try server.handleDatagram(second_hello);
    defer duplicate_hello_outcome.deinit(allocator);
    try expectSameDatagram(server_flight, duplicate_hello_outcome.datagram);
    try expectRecordEpochs(server_flight, &.{ 0, 0, 0, 0, 0 });

    var reordered_buffer: [4096]u8 = undefined;
    const reordered = try reverseRecordOrder(server_flight, &reordered_buffer);
    var client_flight_outcome = try client.handleDatagram(reordered);
    defer client_flight_outcome.deinit(allocator);
    const client_flight = client_flight_outcome.datagram.?;
    try expectRecordEpochs(client_flight, &.{ 0, 0, 0, 0, 1 });

    var client_retry_outcome = try client.handleDatagram(server_flight);
    defer client_retry_outcome.deinit(allocator);
    try expectSameDatagram(client_flight, client_retry_outcome.datagram);

    var server_finished_outcome = try server.handleDatagram(client_flight);
    defer server_finished_outcome.deinit(allocator);
    const server_finished = server_finished_outcome.datagram.?;
    try std.testing.expect(server_finished_outcome.completed);
    try expectRecordEpochs(server_finished, &.{ 0, 1 });

    var server_finished_retry = try server.handleDatagram(client_flight);
    defer server_finished_retry.deinit(allocator);
    try expectSameDatagram(server_finished, server_finished_retry.datagram);

    var client_done = try client.handleDatagram(server_finished);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.completed);
    var client_finished_retry = try client.handleDatagram(server_finished);
    defer client_finished_retry.deinit(allocator);
    try expectSameDatagram(client_flight, client_finished_retry.datagram);
    try std.testing.expect((try server.retransmit()) == null);
    try std.testing.expect((try client.retransmit()) == null);
}

test "DTLS 1.2 handshake rejects fingerprint mismatch and tampered Finished" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var server_certificate_buffer: [512]u8 = undefined;
    var client_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const client_certificate = try decodeTestHex(
        &client_certificate_buffer,
        test_client_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_key = try decodeTestFixed(32, test_client_private_key_hex);
    const server_fingerprint = try testFingerprint(test_server_fingerprint_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{handshake.srtp_profile_aes_128_gcm};

    {
        var wrong_fingerprint = server_fingerprint;
        wrong_fingerprint.bytes[0] ^= 1;
        var server = try DtlsHandshake.init(allocator, .{
            .role = .server,
            .local_random = testSequence(0x10, handshake.random_length),
            .ephemeral_seed = testSequence(0x40, 32),
            .cookie_secret = testSequence(0x70, hello.cookie_length),
            .cipher_suites = &suites,
            .srtp_profiles = &profiles,
            .local_certificate_der = server_certificate,
            .local_private_key = server_key,
            .expected_peer_fingerprint = client_fingerprint,
            .peer_context = "rivulet-peer",
            .now_unix_seconds = test_now_unix_seconds,
        });
        defer server.deinit();
        var client = try DtlsHandshake.init(allocator, .{
            .role = .client,
            .local_random = testSequence(0x20, handshake.random_length),
            .ephemeral_seed = testSequence(0x60, 32),
            .cipher_suites = &suites,
            .srtp_profiles = &profiles,
            .local_certificate_der = client_certificate,
            .local_private_key = client_key,
            .expected_peer_fingerprint = wrong_fingerprint,
            .now_unix_seconds = test_now_unix_seconds,
        });
        defer client.deinit();
        var server_start = try server.start();
        defer server_start.deinit(allocator);
        var client_start = try client.start();
        defer client_start.deinit(allocator);
        var hvr_outcome = try server.handleDatagram(client_start.datagram.?);
        defer hvr_outcome.deinit(allocator);
        var second_hello_outcome = try client.handleDatagram(hvr_outcome.datagram.?);
        defer second_hello_outcome.deinit(allocator);
        var server_flight_outcome = try server.handleDatagram(
            second_hello_outcome.datagram.?,
        );
        defer server_flight_outcome.deinit(allocator);
        try std.testing.expectError(
            error.FingerprintMismatch,
            client.handleDatagram(server_flight_outcome.datagram.?),
        );
        try std.testing.expectEqual(State.failed, client.currentState());
    }

    {
        var server = try DtlsHandshake.init(allocator, .{
            .role = .server,
            .local_random = testSequence(0x10, handshake.random_length),
            .ephemeral_seed = testSequence(0x40, 32),
            .cookie_secret = testSequence(0x70, hello.cookie_length),
            .cipher_suites = &suites,
            .srtp_profiles = &profiles,
            .local_certificate_der = server_certificate,
            .local_private_key = server_key,
            .expected_peer_fingerprint = client_fingerprint,
            .peer_context = "rivulet-peer",
            .now_unix_seconds = test_now_unix_seconds,
        });
        defer server.deinit();
        var client = try DtlsHandshake.init(allocator, .{
            .role = .client,
            .local_random = testSequence(0x20, handshake.random_length),
            .ephemeral_seed = testSequence(0x60, 32),
            .cipher_suites = &suites,
            .srtp_profiles = &profiles,
            .local_certificate_der = client_certificate,
            .local_private_key = client_key,
            .expected_peer_fingerprint = server_fingerprint,
            .now_unix_seconds = test_now_unix_seconds,
        });
        defer client.deinit();
        var server_start = try server.start();
        defer server_start.deinit(allocator);
        var client_start = try client.start();
        defer client_start.deinit(allocator);
        var hvr_outcome = try server.handleDatagram(client_start.datagram.?);
        defer hvr_outcome.deinit(allocator);
        var second_hello_outcome = try client.handleDatagram(hvr_outcome.datagram.?);
        defer second_hello_outcome.deinit(allocator);
        var server_flight_outcome = try server.handleDatagram(
            second_hello_outcome.datagram.?,
        );
        defer server_flight_outcome.deinit(allocator);
        var client_flight_outcome = try client.handleDatagram(
            server_flight_outcome.datagram.?,
        );
        defer client_flight_outcome.deinit(allocator);
        const client_flight = client_flight_outcome.datagram.?;
        const tampered = try allocator.dupe(u8, client_flight);
        defer allocator.free(tampered);
        tampered[tampered.len - 1] ^= 1;
        try std.testing.expectError(
            error.AuthenticationFailed,
            server.handleDatagram(tampered),
        );
        try std.testing.expectEqual(State.failed, server.currentState());
    }
}

test "DTLS 1.2 handshake records inbound peer alerts" {
    const allocator = std.testing.allocator;
    var server_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{handshake.srtp_profile_aes_128_gcm};
    var server = try DtlsHandshake.init(allocator, .{
        .role = .server,
        .local_random = testSequence(0x10, handshake.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = server_certificate,
        .local_private_key = server_key,
        .expected_peer_fingerprint = client_fingerprint,
        .now_unix_seconds = test_now_unix_seconds,
    });
    defer server.deinit();
    var start = try server.start();
    defer start.deinit(allocator);

    const alert_body = try handshake.encodeAlert(allocator, .{
        .level = .fatal,
        .description = .handshake_failure,
    });
    defer allocator.free(alert_body);
    const alert_wire = try dtls.encodeRecord(allocator, .{
        .content_type = .alert,
        .version = .dtls_1_2,
        .epoch = 0,
        .sequence_number = 0,
        .fragment = alert_body,
    });
    defer allocator.free(alert_wire);
    try std.testing.expectError(error.PeerAlert, server.handleDatagram(alert_wire));
    try std.testing.expectEqual(State.failed, server.currentState());
    try std.testing.expectEqual(
        handshake.AlertDescription.handshake_failure,
        server.receivedAlert().?.description,
    );
}

test "DTLS 1.2 handshake validates configuration and certificate key binding" {
    const allocator = std.testing.allocator;
    var server_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_key = try decodeTestFixed(32, test_client_private_key_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{handshake.srtp_profile_aes_128_gcm};
    const base: Config = .{
        .role = .server,
        .local_random = testSequence(0x10, handshake.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = server_certificate,
        .local_private_key = server_key,
        .expected_peer_fingerprint = client_fingerprint,
        .now_unix_seconds = test_now_unix_seconds,
    };
    var valid = try DtlsHandshake.init(allocator, base);
    try std.testing.expectError(
        error.HandshakeNotEstablished,
        valid.protectApplicationData(allocator, "early"),
    );
    valid.deinit();

    var invalid = base;
    invalid.local_random = @splat(0);
    try std.testing.expectError(error.InvalidConfig, DtlsHandshake.init(allocator, invalid));
    invalid = base;
    invalid.ephemeral_seed = @splat(0);
    try std.testing.expectError(error.InvalidConfig, DtlsHandshake.init(allocator, invalid));
    invalid = base;
    invalid.cookie_secret = @splat(0);
    try std.testing.expectError(error.InvalidConfig, DtlsHandshake.init(allocator, invalid));
    invalid = base;
    invalid.local_private_key = client_key;
    try std.testing.expectError(
        error.CertificateKeyMismatch,
        DtlsHandshake.init(allocator, invalid),
    );
    const bad_suites = [_]u16{0xFFFF};
    invalid = base;
    invalid.cipher_suites = &bad_suites;
    try std.testing.expectError(
        error.UnsupportedCipherSuite,
        DtlsHandshake.init(allocator, invalid),
    );
    const rsa_suite = [_]u16{handshake.cipher_suite_ecdhe_rsa_aes_128_gcm_sha256};
    invalid = base;
    invalid.cipher_suites = &rsa_suite;
    try std.testing.expectError(
        error.UnsupportedCipherSuite,
        DtlsHandshake.init(allocator, invalid),
    );
    const bad_profiles = [_]u16{0x0001};
    invalid = base;
    invalid.srtp_profiles = &bad_profiles;
    try std.testing.expectError(
        error.UnsupportedProfile,
        DtlsHandshake.init(allocator, invalid),
    );
    invalid = base;
    invalid.cipher_suites = &.{};
    try std.testing.expectError(error.InvalidConfig, DtlsHandshake.init(allocator, invalid));
}
