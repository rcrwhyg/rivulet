const std = @import("std");
const srt = @import("srt.zig");
const srt_crypto = @import("srt_crypto.zig");

/// A bounded caller-listener SRT handshake state machine. Storage adapters own
/// UDP, timers and retransmission; this core validates protocol transitions and
/// returns durable response bytes.
pub const HandshakeError = srt_crypto.CryptoError || error{
    UnsupportedVersion,
    InvalidHandshake,
    EncryptionRequired,
    TooManyExtensions,
    InvalidPeerAddress,
    HandshakeState,
    CookieMismatch,
    HandshakeAttemptsExhausted,
    HandshakeNotDue,
};

pub const protocol_version_4: u32 = 4;
pub const protocol_version_5: u32 = 5;
/// SRT library version advertised in HSREQ/HSRSP
/// (`major * 0x10000 + minor * 0x100 + patch`). Rivulet implements the SRT
/// 1.5 feature baseline including HSv5 and SECDIST independent keys.
pub const srt_library_version: u32 = 0x0001_0500;
pub const induction_magic: u16 = 0x4A17;
pub const max_extensions = 8;
pub const max_extension_bytes = 1024;
pub const handshake_cif_length = 48;
pub const max_flow_window = 65_535;
pub const handshake_extension_length = 12;
pub const secdist_flag: u32 = 0x0000_0100;
pub const tsbpdsnd_flag: u32 = 0x0000_0001;
pub const tsbpdr_cv_flag: u32 = 0x0000_0002;

pub const Cipher = srt_crypto.Cipher;

pub const HandshakeType = enum(u32) {
    wavehand = 0x0000_0000,
    induction = 0x0000_0001,
    conclusion = 0xFFFF_FFFF,
    agreement = 0xFFFF_FFFE,
    done = 0xFFFF_FFFD,
    _,

    pub fn fromRaw(raw: u32) HandshakeError!HandshakeType {
        return std.enums.fromInt(HandshakeType, raw) orelse error.ProtocolViolation;
    }
};

pub const ExtensionType = enum(u16) {
    handshake_request = 1,
    handshake_response = 2,
    key_material_request = 3,
    key_material_response = 4,
    stream_id = 5,
    congestion_controller = 6,
    packet_filter = 7,
    group_membership = 8,

    pub fn fromRaw(raw: u16) ?ExtensionType {
        return std.enums.fromInt(ExtensionType, raw);
    }
};

pub const Extension = struct {
    type: ExtensionType,
    content: []const u8,
};

pub const Handshake = struct {
    version: u32,
    encryption: Cipher,
    extension_field: u16,
    initial_sequence: u32,
    maximum_transmission_unit: u32,
    maximum_flow_window: u32,
    type: HandshakeType,
    socket_id: u32,
    syn_cookie: u32,
    peer_address: [4]u32,
    extension_storage: [max_extensions]Extension = undefined,
    extension_count: usize = 0,

    pub fn extensions(self: *const Handshake) []const Extension {
        return self.extension_storage[0..self.extension_count];
    }

    pub fn findExtension(self: *const Handshake, kind: ExtensionType) ?*const Extension {
        for (self.extensions()) |*extension| {
            if (extension.type == kind) return extension;
        }
        return null;
    }

    pub fn deinit(self: *Handshake) void {
        self.* = undefined;
    }
};

pub fn encodeHandshakePacket(
    allocator: std.mem.Allocator,
    handshake: Handshake,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
) (HandshakeError || std.mem.Allocator.Error)![]u8 {
    try validateHandshake(&handshake);
    if (handshake.extension_count != 0 and handshake.version != protocol_version_5) {
        return error.InvalidHandshake;
    }
    var cif: std.ArrayListUnmanaged(u8) = .empty;
    defer cif.deinit(allocator);
    try appendU32(&cif, allocator, handshake.version);
    try appendU32(&cif, allocator, (@as(u32, @backingInt(handshake.encryption)) << 16) |
        handshake.extension_field);
    try appendU32(&cif, allocator, handshake.initial_sequence);
    try appendU32(&cif, allocator, handshake.maximum_transmission_unit);
    try appendU32(&cif, allocator, handshake.maximum_flow_window);
    try appendU32(&cif, allocator, @backingInt(handshake.type));
    try appendU32(&cif, allocator, handshake.socket_id);
    try appendU32(&cif, allocator, handshake.syn_cookie);
    for (handshake.peer_address) |word| try appendU32(&cif, allocator, word);
    for (handshake.extensions()) |extension| {
        const blocks = extension.content.len / 4;
        const extension_type: u32 = @as(u32, @backingInt(extension.type)) << 16;
        try appendU32(
            &cif,
            allocator,
            extension_type | @as(u32, @intCast(blocks)),
        );
        try cif.appendSlice(allocator, extension.content);
    }
    return srt.encodeControl(allocator, .{
        .control_type = .handshake,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = timestamp_microseconds,
        .destination_socket_id = destination_socket_id,
        .payload = cif.items,
    });
}

pub fn parseHandshakePacket(
    input: []const u8,
    allocator: std.mem.Allocator,
    expected_destination: u32,
) HandshakeError!Handshake {
    _ = allocator;
    const packet = try parseControlHandshake(
        input,
        expected_destination,
        false,
    );
    return parseHandshakeCif(packet.control.payload);
}

fn parseControlHandshake(
    input: []const u8,
    expected_destination: u32,
    allow_zero_destination: bool,
) HandshakeError!srt.Packet {
    const parsed = try srt.parseExact(input);
    if (parsed != .control or
        parsed.control.control_type != .handshake)
    {
        return error.InvalidHandshake;
    }
    const destination = parsed.control.destination_socket_id;
    if (destination != expected_destination and
        !(allow_zero_destination and destination == 0))
    {
        return error.InvalidHandshake;
    }
    if (parsed.control.type_specific_info != 0 or parsed.control.subtype != 0) {
        return error.InvalidHandshake;
    }
    return parsed;
}

pub fn parseHandshakeCif(payload: []const u8) HandshakeError!Handshake {
    if (payload.len < handshake_cif_length) return error.Truncated;
    if ((payload.len - handshake_cif_length) % 4 != 0) return error.ProtocolViolation;
    const version = readU32(payload[0..4]);
    if (version != protocol_version_4 and version != protocol_version_5) {
        return error.UnsupportedVersion;
    }
    const combined = readU32(payload[4..8]);
    const initial_sequence = readU32(payload[8..12]);
    const maximum_transmission_unit = readU32(payload[12..16]);
    const maximum_flow_window = readU32(payload[16..20]);
    const raw_type = readU32(payload[20..24]);
    var handshake: Handshake = .{
        .version = version,
        .encryption = try Cipher.fromRaw(@truncate(combined >> 16)),
        .extension_field = @truncate(combined & 0xffff),
        .initial_sequence = initial_sequence,
        .maximum_transmission_unit = maximum_transmission_unit,
        .maximum_flow_window = maximum_flow_window,
        .type = try HandshakeType.fromRaw(raw_type),
        .socket_id = readU32(payload[24..28]),
        .syn_cookie = readU32(payload[28..32]),
        .peer_address = .{
            readU32(payload[32..36]),
            readU32(payload[36..40]),
            readU32(payload[40..44]),
            readU32(payload[44..48]),
        },
    };
    try validateHandshake(&handshake);
    var cursor: usize = handshake_cif_length;
    while (cursor < payload.len) {
        if (payload.len < cursor + 4) return error.Truncated;
        const extension_word = readU32(payload[cursor..][0..4]);
        const extension_type = @as(u16, @truncate(extension_word >> 16));
        const blocks = @as(usize, @truncate(extension_word & 0xffff));
        cursor += 4;
        const content_length = blocks * 4;
        if (content_length > max_extension_bytes or payload.len < cursor + content_length) {
            return error.InvalidHandshake;
        }
        if (handshake.extension_count >= max_extensions) return error.TooManyExtensions;
        handshake.extension_storage[handshake.extension_count] = .{
            .type = std.enums.fromInt(
                ExtensionType,
                extension_type,
            ) orelse return error.ProtocolViolation,
            .content = payload[cursor..][0..content_length],
        };
        handshake.extension_count += 1;
        cursor += content_length;
    }
    return handshake;
}

pub fn encodeStreamIdExtension(
    allocator: std.mem.Allocator,
    stream_id: []const u8,
) (HandshakeError || std.mem.Allocator.Error)![]u8 {
    if (stream_id.len == 0 or stream_id.len > srt.max_stream_id) return error.InvalidStreamId;
    if (!std.unicode.utf8ValidateSlice(stream_id)) return error.InvalidStreamId;
    const blocks = (stream_id.len + 3) / 4;
    const output = try allocator.alloc(u8, blocks * 4);
    @memset(output, 0);
    for (0..blocks) |block| {
        const base = block * 4;
        for (0..4) |index| {
            const source = base + index;
            if (source < stream_id.len) {
                output[base + 3 - index] = stream_id[source];
            }
        }
    }
    return output;
}

pub fn decodeStreamIdExtension(
    allocator: std.mem.Allocator,
    content: []const u8,
) (HandshakeError || std.mem.Allocator.Error)![]u8 {
    if (content.len == 0 or content.len % 4 != 0) return error.InvalidStreamId;
    const decoded = try allocator.alloc(u8, content.len);
    defer allocator.free(decoded);
    for (0..content.len / 4) |block| {
        const base = block * 4;
        for (0..4) |index| {
            decoded[base + index] = content[base + 3 - index];
        }
    }
    var length: usize = 0;
    while (length < decoded.len) : (length += 1) {
        if (decoded[length] == 0) break;
    }
    if (!std.unicode.utf8ValidateSlice(decoded[0..length])) {
        return error.InvalidStreamId;
    }
    var padding: usize = length;
    while (padding < decoded.len) : (padding += 1) {
        if (decoded[padding] != 0) return error.InvalidStreamId;
    }
    return allocator.dupe(u8, decoded[0..length]);
}

pub const ListenerConfig = struct {
    local_socket_id: u32,
    local_address: [4]u32,
    local_port: u16,
    initial_sequence: u32 = 1,
    advertised_cipher: Cipher,
    maximum_transmission_unit: u32,
    maximum_flow_window: u32,
    cookie_secret: []const u8,
    passphrase: ?[]const u8 = null,
    crypto_mode: srt_crypto.CryptoMode = .aes_ctr,
    random: ?std.Random = null,
    /// SRT "Receiver TSBPD Delay" field: delay this listener uses when
    /// receiving data.
    receiver_delay_ms: u16 = 120,
    /// SRT "Sender TSBPD Delay" field: delay proposed for the peer when it
    /// receives data sent by this listener.
    sender_delay_ms: u16 = 120,

    pub fn validate(self: *const ListenerConfig) HandshakeError!void {
        if (self.local_socket_id == 0) return error.InvalidHandshake;
        if (self.initial_sequence >= srt.sequence_modulus) {
            return error.InvalidHandshake;
        }
        if (self.maximum_transmission_unit < srt.header_length or
            self.maximum_transmission_unit > srt.max_mtu) return error.InvalidHandshake;
        if (self.maximum_flow_window == 0 or self.maximum_flow_window > max_flow_window) {
            return error.InvalidHandshake;
        }
        if (self.cookie_secret.len == 0 or
            self.cookie_secret.len > 64)
        {
            return error.InvalidHandshake;
        }
        if (self.passphrase) |passphrase| {
            if (passphrase.len == 0 or
                passphrase.len > srt_crypto.max_passphrase_length)
            {
                return error.InvalidPassphrase;
            }
            if (self.advertised_cipher != .aes_128 and
                self.advertised_cipher != .aes_256)
            {
                return error.UnsupportedCipher;
            }
            if (self.crypto_mode != .aes_ctr) return error.UnsupportedCryptoMode;
            if (self.random == null) return error.InvalidHandshake;
        }
    }
};

pub const ListenerState = enum(u8) {
    await_induction,
    await_conclusion,
    established,
    rejected,
};

pub const CallerConfig = struct {
    caller_socket_id: u32,
    listener_socket_id: u32 = 0,
    initial_sequence: u32,
    maximum_transmission_unit: u32,
    maximum_flow_window: u32,
    stream_id: []const u8,
    advertised_cipher: Cipher = .none,
    passphrase: ?[]const u8 = null,
    crypto_mode: srt_crypto.CryptoMode = .aes_ctr,
    random: ?std.Random = null,
    /// SRT "Receiver TSBPD Delay" field: local receive delay proposal.
    receiver_delay_ms: u16 = 120,
    /// SRT "Sender TSBPD Delay" field: proposed peer receive delay when the
    /// peer receives data sent by this caller.
    sender_delay_ms: u16 = 120,
    retry_timeout_us: u32 = 250_000,
    maximum_retry_timeout_us: u32 = 2_000_000,
    maximum_attempts: u32 = 5,

    pub fn validate(self: *const CallerConfig) HandshakeError!void {
        if (self.caller_socket_id == 0) return error.InvalidHandshake;
        if (self.initial_sequence >= srt.sequence_modulus) return error.InvalidHandshake;
        if (self.maximum_transmission_unit < srt.header_length or
            self.maximum_transmission_unit > srt.max_mtu) return error.InvalidHandshake;
        if (self.maximum_flow_window == 0 or self.maximum_flow_window > max_flow_window) {
            return error.InvalidHandshake;
        }
        if (self.stream_id.len == 0 or
            self.stream_id.len > srt.max_stream_id)
        {
            return error.InvalidStreamId;
        }
        if (self.retry_timeout_us == 0 or
            self.retry_timeout_us > 30 * std.time.us_per_s)
        {
            return error.InvalidHandshake;
        }
        if (self.maximum_retry_timeout_us < self.retry_timeout_us or
            self.maximum_retry_timeout_us > 60 * std.time.us_per_s) return error.InvalidHandshake;
        if (self.maximum_attempts == 0 or self.maximum_attempts > 16) return error.InvalidHandshake;
        if (self.passphrase) |passphrase| {
            if (passphrase.len == 0 or
                passphrase.len > srt_crypto.max_passphrase_length)
            {
                return error.InvalidPassphrase;
            }
            if (self.advertised_cipher != .aes_128 and
                self.advertised_cipher != .aes_256)
            {
                return error.UnsupportedCipher;
            }
            if (self.crypto_mode != .aes_ctr) return error.UnsupportedCryptoMode;
            if (self.random == null) return error.InvalidHandshake;
        }
    }
};

pub const CallerState = enum(u8) {
    send_induction,
    await_induction,
    send_conclusion,
    await_conclusion,
    established,
    rejected,
};

pub const CallerWire = struct {
    state: CallerState,
    wire: []u8,
    destination_socket_id: u32,

    pub fn deinit(self: *CallerWire, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }
};

pub const NegotiatedCaller = struct {
    listener_socket_id: u32,
    initial_sequence: u32,
    listener_initial_sequence: u32,
    encryption: Cipher,
    maximum_transmission_unit: u32,
    maximum_flow_window: u32,
};

pub const CallerHandshake = struct {
    config: CallerConfig,
    state: CallerState = .send_induction,
    listener_socket_id: u32 = 0,
    listener_initial_sequence: u32 = 0,
    listener_address: [4]u32 = @splat(0),
    syn_cookie: u32 = 0,
    negotiated_encryption: Cipher = .none,
    negotiated_mtu: u32 = 0,
    negotiated_flow_window: u32 = 0,
    retry_timeout_us: u32 = 0,
    retry_deadline_us: ?u64 = null,
    handshake_attempts: u32 = 0,
    local_receive_delay_ms: u16 = 0,
    peer_receive_delay_ms: u16 = 0,
    transmit_key: ?srt_crypto.KeyMaterial = null,
    receive_key: ?srt_crypto.KeyMaterial = null,

    pub fn init(config: CallerConfig) HandshakeError!CallerHandshake {
        try config.validate();
        var handshake: CallerHandshake = .{
            .config = config,
            .retry_timeout_us = config.retry_timeout_us,
            .negotiated_mtu = config.maximum_transmission_unit,
            .negotiated_flow_window = config.maximum_flow_window,
            .local_receive_delay_ms = config.receiver_delay_ms,
            .peer_receive_delay_ms = config.sender_delay_ms,
        };
        if (config.passphrase != null) {
            handshake.transmit_key = try srt_crypto.KeyMaterial.generate(
                config.advertised_cipher,
                config.random.?,
            );
        }
        return handshake;
    }

    pub fn deinit(self: *CallerHandshake) void {
        if (self.receive_key) |*key| key.deinit();
        if (self.transmit_key) |*key| key.deinit();
        self.* = undefined;
    }

    pub fn transmitKeyMaterial(
        self: *const CallerHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.transmit_key) |*key| return key;
        return null;
    }

    pub fn receiveKeyMaterial(
        self: *const CallerHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.receive_key) |*key| return key;
        return null;
    }

    pub fn localReceiveDelayMs(self: *const CallerHandshake) u16 {
        return self.local_receive_delay_ms;
    }

    pub fn peerReceiveDelayMs(self: *const CallerHandshake) u16 {
        return self.peer_receive_delay_ms;
    }

    pub fn negotiated(self: *const CallerHandshake) ?NegotiatedCaller {
        if (self.state != .established) return null;
        return .{
            .listener_socket_id = self.listener_socket_id,
            .initial_sequence = self.config.initial_sequence,
            .listener_initial_sequence = self.listener_initial_sequence,
            .encryption = self.negotiated_encryption,
            .maximum_transmission_unit = self.negotiated_mtu,
            .maximum_flow_window = self.negotiated_flow_window,
        };
    }

    pub fn handshakeDue(self: *const CallerHandshake, now_us: u64) bool {
        if (self.state != .await_induction and self.state != .await_conclusion) return false;
        const deadline = self.retry_deadline_us orelse return false;
        return now_us >= deadline;
    }

    /// Produces the initial handshake datagram for the current phase.
    pub fn start(
        self: *CallerHandshake,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!CallerWire {
        if (self.state != .send_induction and
            self.state != .send_conclusion)
        {
            return error.HandshakeState;
        }
        if (self.state == .send_induction or self.state == .await_induction) {
            const wire = try self.renderInduction(allocator, timestamp_microseconds);
            self.markSend(now_us);
            return .{
                .state = self.state,
                .wire = wire,
                .destination_socket_id = 0,
            };
        }
        const wire = try self.renderConclusion(allocator, timestamp_microseconds);
        self.markSend(now_us);
        return .{
            .state = self.state,
            .wire = wire,
            .destination_socket_id = self.listener_socket_id,
        };
    }

    /// Retransmits the current handshake datagram once its deadline is due.
    pub fn retry(
        self: *CallerHandshake,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!?CallerWire {
        if (self.state != .await_induction and
            self.state != .await_conclusion)
        {
            return error.HandshakeState;
        }
        if (self.handshake_attempts >= self.config.maximum_attempts) {
            self.state = .rejected;
            self.retry_deadline_us = null;
            return error.HandshakeAttemptsExhausted;
        }
        if (!self.handshakeDue(now_us)) return error.HandshakeNotDue;
        const wire = switch (self.state) {
            .await_induction => try self.renderInduction(allocator, timestamp_microseconds),
            .await_conclusion => try self.renderConclusion(allocator, timestamp_microseconds),
            else => return error.HandshakeState,
        };
        self.markSend(now_us);
        return .{
            .state = self.state,
            .wire = wire,
            .destination_socket_id = if (self.state == .await_induction)
                0
            else
                self.listener_socket_id,
        };
    }

    fn markSend(self: *CallerHandshake, now_us: u64) void {
        self.handshake_attempts += 1;
        self.retry_deadline_us = now_us + self.retry_timeout_us;
        const doubled: u64 = @as(u64, self.retry_timeout_us) * 2;
        self.retry_timeout_us = @intCast(@min(doubled, self.config.maximum_retry_timeout_us));
    }

    fn resetRetry(self: *CallerHandshake) void {
        self.retry_timeout_us = self.config.retry_timeout_us;
        self.retry_deadline_us = null;
        self.handshake_attempts = 0;
    }

    fn renderInduction(
        self: *CallerHandshake,
        allocator: std.mem.Allocator,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)![]u8 {
        if (self.state == .send_induction or self.state == .await_induction) {
            const handshake: Handshake = .{
                .version = protocol_version_4,
                .encryption = .none,
                .extension_field = 2,
                .initial_sequence = self.config.initial_sequence,
                .maximum_transmission_unit = self.config.maximum_transmission_unit,
                .maximum_flow_window = self.config.maximum_flow_window,
                .type = .induction,
                .socket_id = self.config.caller_socket_id,
                .syn_cookie = 0,
                .peer_address = @splat(0),
            };
            const wire = try encodeHandshakePacket(allocator, handshake, timestamp_microseconds, 0);
            self.state = .await_induction;
            return wire;
        }
        return error.HandshakeState;
    }

    fn renderConclusion(
        self: *CallerHandshake,
        allocator: std.mem.Allocator,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)![]u8 {
        const stream_id = try encodeStreamIdExtension(allocator, self.config.stream_id);
        defer allocator.free(stream_id);
        var extensions: [max_extensions]Extension = undefined;
        extensions[0] = .{ .type = .stream_id, .content = stream_id };
        const encrypted = self.config.passphrase != null;
        const capabilities = buildCapabilities(
            0x0000_003f | (if (encrypted) secdist_flag else 0),
            self.local_receive_delay_ms,
            self.peer_receive_delay_ms,
        );
        extensions[1] = .{ .type = .handshake_request, .content = &capabilities };
        var km_request: ?[]u8 = null;
        defer if (km_request) |wire| allocator.free(wire);
        var extension_count: usize = 2;
        var extension_field: u16 = 1 | 4;
        if (encrypted) {
            const transmit_key = self.transmit_key orelse
                return error.InvalidState;
            const wire = try srt_crypto.encodeKeyMaterial(
                allocator,
                &transmit_key,
                self.config.passphrase.?,
            );
            km_request = wire;
            extensions[2] = .{
                .type = .key_material_request,
                .content = wire,
            };
            extension_count = 3;
            extension_field |= 2;
        }
        const handshake: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = extension_field,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .conclusion,
            .socket_id = self.config.caller_socket_id,
            .syn_cookie = self.syn_cookie,
            .peer_address = self.listener_address,
            .extension_storage = extensions,
            .extension_count = extension_count,
        };
        const wire = try encodeHandshakePacket(
            allocator,
            handshake,
            timestamp_microseconds,
            self.listener_socket_id,
        );
        self.state = .await_conclusion;
        return wire;
    }

    pub fn handleResponse(
        self: *CallerHandshake,
        allocator: std.mem.Allocator,
        input: []const u8,
        source_address: [4]u32,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!?CallerWire {
        if (self.state != .await_induction and self.state != .await_conclusion) {
            return error.HandshakeState;
        }
        var response = try parseHandshakePacket(input, allocator, self.config.caller_socket_id);
        defer response.deinit();
        if (response.type == .done) {
            self.state = .rejected;
            return null;
        }

        if (self.state == .await_induction) {
            if (response.type != .induction or response.version != protocol_version_5 or
                response.extension_field != induction_magic or response.syn_cookie == 0 or
                response.socket_id == 0 or
                response.initial_sequence != self.config.initial_sequence)
            {
                return error.InvalidHandshake;
            }
            self.state = .send_conclusion;
            self.listener_socket_id = response.socket_id;
            self.listener_address = source_address;
            self.syn_cookie = response.syn_cookie;
            self.negotiated_encryption = response.encryption;
            self.negotiated_mtu = response.maximum_transmission_unit;
            self.negotiated_flow_window = response.maximum_flow_window;
            self.resetRetry();
            return try self.start(allocator, now_us, timestamp_microseconds);
        }

        if (response.type != .conclusion or response.version != protocol_version_5 or
            response.socket_id != self.listener_socket_id or
            response.syn_cookie != 0 or
            response.findExtension(.handshake_response) == null) return error.InvalidHandshake;
        const response_capabilities = response.findExtension(.handshake_response).?;
        if (response_capabilities.content.len != handshake_extension_length) {
            return error.InvalidHandshake;
        }
        const response_flags = readU32(response_capabilities.content[4..8]);
        applyResponseDelays(
            &self.local_receive_delay_ms,
            &self.peer_receive_delay_ms,
            response_flags,
            readCapabilityDelays(response_capabilities.content),
        );
        if (self.config.passphrase) |passphrase| {
            if (response.extension_field != (1 | 2) or
                response.encryption != self.config.advertised_cipher or
                (response_flags & secdist_flag) == 0)
            {
                return error.InvalidHandshake;
            }
            const km_response = response.findExtension(.key_material_response) orelse
                return error.InvalidHandshake;
            if (km_response.content.len == 4) {
                switch (try srt_crypto.decodeKeyMaterialError(km_response.content)) {
                    .bad_secret => return error.BadSecret,
                    .bad_crypto_mode => return error.UnsupportedCryptoMode,
                    else => return error.InvalidHandshake,
                }
            }
            var parsed = try srt_crypto.decodeKeyMaterial(
                allocator,
                km_response.content,
                passphrase,
            );
            defer parsed.deinit();
            if (parsed.material.cipher != response.encryption) {
                return error.InvalidHandshake;
            }
            if (self.receive_key) |*existing| existing.deinit();
            self.receive_key = parsed.material;
        } else if (response.extension_field != 1 or
            response.findExtension(.key_material_response) != null)
        {
            return error.InvalidHandshake;
        }
        self.state = .established;
        self.resetRetry();
        self.listener_initial_sequence = response.initial_sequence;
        self.negotiated_encryption = response.encryption;
        self.negotiated_mtu = response.maximum_transmission_unit;
        self.negotiated_flow_window = response.maximum_flow_window;
        return null;
    }
};

fn buildCapabilities(
    flags: u32,
    receiver_delay_ms: u16,
    sender_delay_ms: u16,
) [handshake_extension_length]u8 {
    var output: [handshake_extension_length]u8 = undefined;
    std.mem.writeInt(u32, output[0..4], srt_library_version, .big);
    std.mem.writeInt(u32, output[4..8], flags, .big);
    std.mem.writeInt(u16, output[8..10], receiver_delay_ms, .big);
    std.mem.writeInt(u16, output[10..12], sender_delay_ms, .big);
    return output;
}

const CapabilityDelays = struct {
    receiver_delay_ms: u16,
    sender_delay_ms: u16,
};

fn readCapabilityDelays(content: []const u8) CapabilityDelays {
    return .{
        .receiver_delay_ms = std.mem.readInt(u16, content[8..10], .big),
        .sender_delay_ms = std.mem.readInt(u16, content[10..12], .big),
    };
}

/// HSREQ uses "sender delay" for the peer's proposed receive delay and
/// "receiver delay" for the peer's own receive delay.
fn applyRequestDelays(
    local_receive_ms: *u16,
    peer_receive_ms: *u16,
    flags: u32,
    delays: CapabilityDelays,
) void {
    if ((flags & tsbpdsnd_flag) != 0) {
        local_receive_ms.* = @max(
            local_receive_ms.*,
            delays.sender_delay_ms,
        );
    }
    if ((flags & tsbpdr_cv_flag) != 0) {
        peer_receive_ms.* = @max(
            peer_receive_ms.*,
            delays.receiver_delay_ms,
        );
    }
}

/// HSRSP returns the responder's final receive delay in the receiver field
/// and the initiator's final receive delay in the sender field.
fn applyResponseDelays(
    local_receive_ms: *u16,
    peer_receive_ms: *u16,
    flags: u32,
    delays: CapabilityDelays,
) void {
    if ((flags & tsbpdr_cv_flag) != 0) {
        peer_receive_ms.* = delays.receiver_delay_ms;
    }
    if ((flags & tsbpdsnd_flag) != 0) {
        local_receive_ms.* = delays.sender_delay_ms;
    }
}

pub const RendezvousConfig = struct {
    local_socket_id: u32,
    initial_sequence: u32,
    maximum_transmission_unit: u32,
    maximum_flow_window: u32,
    local_cookie: u32,
    advertised_cipher: Cipher = .none,
    passphrase: ?[]const u8 = null,
    crypto_mode: srt_crypto.CryptoMode = .aes_ctr,
    random: ?std.Random = null,
    stream_id: []const u8 = &.{},
    receiver_delay_ms: u16 = 120,
    sender_delay_ms: u16 = 120,
    retry_timeout_us: u32 = 250_000,
    maximum_retry_timeout_us: u32 = 2_000_000,
    maximum_attempts: u32 = 6,

    pub fn validate(self: *const RendezvousConfig) HandshakeError!void {
        if (self.local_socket_id == 0 or self.local_cookie == 0) return error.InvalidHandshake;
        if (self.initial_sequence >= srt.sequence_modulus) return error.InvalidHandshake;
        if (self.maximum_transmission_unit < srt.header_length or
            self.maximum_transmission_unit > srt.max_mtu) return error.InvalidHandshake;
        if (self.maximum_flow_window == 0 or self.maximum_flow_window > max_flow_window) {
            return error.InvalidHandshake;
        }
        if (self.stream_id.len > srt.max_stream_id) return error.InvalidStreamId;
        if (self.passphrase) |passphrase| {
            if (passphrase.len == 0 or
                passphrase.len > srt_crypto.max_passphrase_length)
            {
                return error.InvalidPassphrase;
            }
            if (self.advertised_cipher != .aes_128 and
                self.advertised_cipher != .aes_256)
            {
                return error.UnsupportedCipher;
            }
            if (self.crypto_mode != .aes_ctr) return error.UnsupportedCryptoMode;
            if (self.random == null) return error.InvalidHandshake;
        }
        if (self.retry_timeout_us == 0 or
            self.retry_timeout_us > 30 * std.time.us_per_s)
        {
            return error.InvalidHandshake;
        }
        if (self.maximum_retry_timeout_us < self.retry_timeout_us or
            self.maximum_retry_timeout_us > 60 * std.time.us_per_s) return error.InvalidHandshake;
        if (self.maximum_attempts == 0 or self.maximum_attempts > 16) return error.InvalidHandshake;
    }
};

fn parseRendezvousHandshakePacket(
    input: []const u8,
    allocator: std.mem.Allocator,
    local_socket_id: u32,
) HandshakeError!Handshake {
    _ = allocator;
    const packet = try srt.parseExact(input);
    if (packet != .control or packet.control.control_type != .handshake or
        packet.control.subtype != 0 or
        packet.control.type_specific_info != 0)
    {
        return error.InvalidHandshake;
    }
    const destination = packet.control.destination_socket_id;
    if (destination != 0 and destination != local_socket_id) return error.InvalidHandshake;
    return parseHandshakeCif(packet.control.payload);
}

pub const RendezvousState = enum(u8) {
    waving,
    attention,
    initiated,
    connected,
    rejected,
};

pub const RendezvousRole = enum(u8) {
    initiator,
    responder,
};

pub const RendezvousWire = struct {
    state: RendezvousState,
    wire: []u8,
    destination_socket_id: u32,

    pub fn deinit(self: *RendezvousWire, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }
};

pub const RendezvousHandshake = struct {
    config: RendezvousConfig,
    state: RendezvousState = .waving,
    role: ?RendezvousRole = null,
    peer_socket_id: u32 = 0,
    peer_cookie: u32 = 0,
    peer_initial_sequence: u32 = 0,
    negotiated_encryption: Cipher = .none,
    negotiated_mtu: u32 = 0,
    negotiated_flow_window: u32 = 0,
    retry_timeout_us: u32 = 0,
    retry_deadline_us: ?u64 = null,
    handshake_attempts: u32 = 0,
    local_receive_delay_ms: u16 = 0,
    peer_receive_delay_ms: u16 = 0,
    transmit_key: ?srt_crypto.KeyMaterial = null,
    receive_key: ?srt_crypto.KeyMaterial = null,

    pub fn init(config: RendezvousConfig) HandshakeError!RendezvousHandshake {
        try config.validate();
        var handshake: RendezvousHandshake = .{
            .config = config,
            .retry_timeout_us = config.retry_timeout_us,
            .negotiated_mtu = config.maximum_transmission_unit,
            .negotiated_flow_window = config.maximum_flow_window,
            .local_receive_delay_ms = config.receiver_delay_ms,
            .peer_receive_delay_ms = config.sender_delay_ms,
        };
        if (config.passphrase != null) {
            handshake.transmit_key = try srt_crypto.KeyMaterial.generate(
                config.advertised_cipher,
                config.random.?,
            );
        }
        return handshake;
    }

    pub fn deinit(self: *RendezvousHandshake) void {
        if (self.receive_key) |*key| key.deinit();
        if (self.transmit_key) |*key| key.deinit();
        self.* = undefined;
    }

    pub fn transmitKeyMaterial(
        self: *const RendezvousHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.transmit_key) |*key| return key;
        return null;
    }

    pub fn receiveKeyMaterial(
        self: *const RendezvousHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.receive_key) |*key| return key;
        return null;
    }

    pub fn localReceiveDelayMs(self: *const RendezvousHandshake) u16 {
        return self.local_receive_delay_ms;
    }

    pub fn peerReceiveDelayMs(self: *const RendezvousHandshake) u16 {
        return self.peer_receive_delay_ms;
    }

    pub fn handshakeDue(self: *const RendezvousHandshake, now_us: u64) bool {
        if (self.state == .connected or self.state == .rejected) return false;
        const deadline = self.retry_deadline_us orelse return false;
        return now_us >= deadline;
    }

    pub fn start(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!RendezvousWire {
        if (self.state != .waving) return error.HandshakeState;
        const handshake: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 0,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .wavehand,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.config.local_cookie,
            .peer_address = @splat(0),
        };
        const wire = try encodeHandshakePacket(allocator, handshake, timestamp_microseconds, 0);
        self.markSend(now_us);
        return .{ .state = self.state, .wire = wire, .destination_socket_id = 0 };
    }

    pub fn retry(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!RendezvousWire {
        if (self.state == .connected or self.state == .rejected) return error.HandshakeState;
        if (self.handshake_attempts >= self.config.maximum_attempts) {
            self.state = .rejected;
            self.retry_deadline_us = null;
            return error.HandshakeAttemptsExhausted;
        }
        if (!self.handshakeDue(now_us)) return error.HandshakeNotDue;
        const wire = if (self.role) |role|
            switch (role) {
                .initiator => try self.renderConclusion(
                    allocator,
                    .initiator,
                    now_us,
                    timestamp_microseconds,
                ),
                .responder => try self.renderConclusion(
                    allocator,
                    .responder,
                    now_us,
                    timestamp_microseconds,
                ),
            }
        else
            try self.renderWavehand(allocator, timestamp_microseconds);
        self.markSend(now_us);
        return wire;
    }

    pub fn handle(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!?RendezvousWire {
        if (self.state == .rejected) return error.HandshakeState;
        var handshake = try parseRendezvousHandshakePacket(
            input,
            allocator,
            self.config.local_socket_id,
        );
        defer handshake.deinit();
        if (handshake.type == .done) {
            self.state = .rejected;
            return null;
        }
        if (handshake.socket_id == 0 or handshake.socket_id == self.config.local_socket_id or
            handshake.syn_cookie == 0) return error.InvalidHandshake;

        if (self.peer_socket_id == 0) {
            self.peer_socket_id = handshake.socket_id;
            self.peer_cookie = handshake.syn_cookie;
            self.peer_initial_sequence = handshake.initial_sequence;
        } else if (handshake.socket_id != self.peer_socket_id or
            handshake.syn_cookie != self.peer_cookie) return error.InvalidHandshake;
        if (self.peer_cookie == self.config.local_cookie) return error.CookieMismatch;
        if (self.role == null) {
            self.role = if (self.config.local_cookie > self.peer_cookie)
                .initiator
            else
                .responder;
        }
        self.negotiated_encryption = handshake.encryption;
        self.negotiated_mtu = handshake.maximum_transmission_unit;
        self.negotiated_flow_window = handshake.maximum_flow_window;

        if (handshake.type == .wavehand) {
            return try self.handleWavehand(allocator, &handshake, now_us, timestamp_microseconds);
        }
        if (handshake.type == .conclusion) {
            return try self.handleConclusion(allocator, &handshake, now_us, timestamp_microseconds);
        }
        if (handshake.type == .agreement) {
            if (self.role != .responder or self.state != .initiated) return error.InvalidHandshake;
            self.state = .connected;
            self.retry_deadline_us = null;
            return null;
        }
        return error.InvalidHandshake;
    }

    fn handleWavehand(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!?RendezvousWire {
        if (self.state != .waving and self.state != .attention) return error.InvalidHandshake;
        self.state = .attention;
        const role = self.role.?;
        if (role == .initiator) {
            return try self.renderConclusion(
                allocator,
                .initiator,
                now_us,
                timestamp_microseconds,
            );
        }
        const response: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 0,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .conclusion,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.config.local_cookie,
            .peer_address = @splat(0),
        };
        const wire = try encodeHandshakePacket(
            allocator,
            response,
            timestamp_microseconds,
            handshake.socket_id,
        );
        self.markSend(now_us);
        return .{
            .state = self.state,
            .wire = wire,
            .destination_socket_id = handshake.socket_id,
        };
    }

    fn handleConclusion(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!?RendezvousWire {
        if (handshake.initial_sequence < srt.sequence_modulus) {
            self.peer_initial_sequence = handshake.initial_sequence;
        }
        const has_hsreq = handshake.findExtension(.handshake_request) != null;
        const has_hsrsp = handshake.findExtension(.handshake_response) != null;
        if (self.role == .initiator) {
            if (self.state != .attention and self.state != .initiated) {
                return error.InvalidHandshake;
            }
            if (!has_hsrsp) {
                if (has_hsreq) return error.InvalidHandshake;
                const wire = try self.renderConclusion(
                    allocator,
                    .initiator,
                    now_us,
                    timestamp_microseconds,
                );
                self.state = .initiated;
                return wire;
            }
            try self.acceptPeerCapabilitiesAndKey(
                allocator,
                handshake,
                .handshake_response,
                .key_material_response,
            );
            self.state = .connected;
            const agreement: Handshake = self.agreementHandshake();
            const wire = try encodeHandshakePacket(
                allocator,
                agreement,
                timestamp_microseconds,
                self.peer_socket_id,
            );
            self.retry_deadline_us = null;
            return .{
                .state = self.state,
                .wire = wire,
                .destination_socket_id = self.peer_socket_id,
            };
        }
        if (self.role == .responder) {
            if (self.state != .attention and self.state != .initiated) {
                return error.InvalidHandshake;
            }
            if (!has_hsreq or has_hsrsp) return error.InvalidHandshake;
            try self.acceptPeerCapabilitiesAndKey(
                allocator,
                handshake,
                .handshake_request,
                .key_material_request,
            );
            self.state = .initiated;
            return try self.renderConclusion(
                allocator,
                .responder,
                now_us,
                timestamp_microseconds,
            );
        }
        return error.InvalidHandshake;
    }

    fn acceptPeerCapabilitiesAndKey(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        capability_type: ExtensionType,
        key_type: ExtensionType,
    ) HandshakeError!void {
        const capabilities = handshake.findExtension(capability_type) orelse
            return error.InvalidHandshake;
        if (capabilities.content.len != handshake_extension_length) {
            return error.InvalidHandshake;
        }
        const flags = readU32(capabilities.content[4..8]);
        if (capability_type == .handshake_request) {
            applyRequestDelays(
                &self.local_receive_delay_ms,
                &self.peer_receive_delay_ms,
                flags,
                readCapabilityDelays(capabilities.content),
            );
        } else if (capability_type == .handshake_response) {
            applyResponseDelays(
                &self.local_receive_delay_ms,
                &self.peer_receive_delay_ms,
                flags,
                readCapabilityDelays(capabilities.content),
            );
        } else {
            return error.InvalidHandshake;
        }
        const encrypted = self.config.passphrase != null;
        if (!encrypted) {
            if (handshake.encryption != .none or
                (handshake.extension_field & 2) != 0 or
                handshake.findExtension(key_type) != null)
            {
                return error.EncryptionRequired;
            }
            return;
        }
        if (handshake.encryption != self.config.advertised_cipher or
            (handshake.extension_field & 2) == 0 or
            (flags & secdist_flag) == 0)
        {
            return error.InvalidHandshake;
        }
        const key_extension = handshake.findExtension(key_type) orelse
            return error.InvalidHandshake;
        if (key_extension.content.len == 4) {
            switch (try srt_crypto.decodeKeyMaterialError(
                key_extension.content,
            )) {
                .bad_secret => return error.BadSecret,
                .bad_crypto_mode => return error.UnsupportedCryptoMode,
                else => return error.InvalidHandshake,
            }
        }
        var parsed = try srt_crypto.decodeKeyMaterial(
            allocator,
            key_extension.content,
            self.config.passphrase.?,
        );
        defer parsed.deinit();
        if (parsed.material.cipher != handshake.encryption) {
            return error.InvalidHandshake;
        }
        if (self.receive_key) |*existing| existing.deinit();
        self.receive_key = parsed.material;
    }

    fn renderConclusion(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        role: RendezvousRole,
        now_us: u64,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!RendezvousWire {
        var handshake: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 0,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .conclusion,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.config.local_cookie,
            .peer_address = @splat(0),
        };
        const encrypted = self.config.passphrase != null;
        const capabilities = buildCapabilities(
            0x0000_003f | (if (encrypted) secdist_flag else 0),
            self.local_receive_delay_ms,
            self.peer_receive_delay_ms,
        );
        handshake.extension_field = @as(u16, 1) |
            @as(u16, if (encrypted) 2 else 0);
        var km_wire: ?[]u8 = null;
        defer if (km_wire) |wire| allocator.free(wire);
        if (role == .initiator) {
            handshake.extension_storage[0] = .{
                .type = .handshake_request,
                .content = &capabilities,
            };
            handshake.extension_count = 1;
            if (encrypted) {
                const key = self.transmit_key orelse return error.InvalidState;
                const wire = try srt_crypto.encodeKeyMaterial(
                    allocator,
                    &key,
                    self.config.passphrase.?,
                );
                km_wire = wire;
                handshake.extension_storage[1] = .{
                    .type = .key_material_request,
                    .content = wire,
                };
                handshake.extension_count = 2;
            }
        } else {
            handshake.extension_storage[0] = .{
                .type = .handshake_response,
                .content = &capabilities,
            };
            handshake.extension_count = 1;
            if (encrypted) {
                const key = self.transmit_key orelse return error.InvalidState;
                const wire = try srt_crypto.encodeKeyMaterial(
                    allocator,
                    &key,
                    self.config.passphrase.?,
                );
                km_wire = wire;
                handshake.extension_storage[1] = .{
                    .type = .key_material_response,
                    .content = wire,
                };
                handshake.extension_count = 2;
            }
        }
        const wire = try encodeHandshakePacket(
            allocator,
            handshake,
            timestamp_microseconds,
            self.peer_socket_id,
        );
        self.markSend(now_us);
        return .{
            .state = self.state,
            .wire = wire,
            .destination_socket_id = self.peer_socket_id,
        };
    }

    fn renderWavehand(
        self: *RendezvousHandshake,
        allocator: std.mem.Allocator,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!RendezvousWire {
        const handshake: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 0,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .wavehand,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.config.local_cookie,
            .peer_address = @splat(0),
        };
        const wire = try encodeHandshakePacket(allocator, handshake, timestamp_microseconds, 0);
        return .{ .state = self.state, .wire = wire, .destination_socket_id = 0 };
    }

    fn markSend(self: *RendezvousHandshake, now_us: u64) void {
        self.handshake_attempts += 1;
        self.retry_deadline_us = now_us + self.retry_timeout_us;
        const doubled: u64 = @as(u64, self.retry_timeout_us) * 2;
        self.retry_timeout_us = @intCast(@min(doubled, self.config.maximum_retry_timeout_us));
    }

    fn agreementHandshake(self: *const RendezvousHandshake) Handshake {
        return .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 0,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .agreement,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.config.local_cookie,
            .peer_address = @splat(0),
        };
    }
};

pub fn rendezvousCookie(
    local_address: [4]u32,
    local_port: u16,
    peer_address: [4]u32,
    peer_port: u16,
    timestamp_minute: u64,
    secret: []const u8,
) u32 {
    var context: [40]u8 = undefined;
    inline for (local_address, 0..) |word, index| {
        std.mem.writeInt(u32, context[index * 4 ..][0..4], word, .big);
    }
    std.mem.writeInt(u16, context[16..18], local_port, .big);
    inline for (peer_address, 0..) |word, index| {
        std.mem.writeInt(u32, context[18 + index * 4 ..][0..4], word, .big);
    }
    std.mem.writeInt(u16, context[34..36], peer_port, .big);
    std.mem.writeInt(u32, context[36..40], @truncate(timestamp_minute), .little);
    var digest: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&digest, &context, secret);
    return std.mem.readInt(u32, digest[0..4], .big);
}

pub const AcceptedHandshake = struct {
    caller_socket_id: u32,
    /// Decoded stream-id bytes are owned by this value and released by `deinit`.
    stream_id: ?[]u8,
    wire: []u8,

    pub fn deinit(self: *AcceptedHandshake, allocator: std.mem.Allocator) void {
        if (self.stream_id) |stream_id| allocator.free(stream_id);
        allocator.free(self.wire);
        self.* = undefined;
    }
};

pub const ListenerHandshake = struct {
    config: ListenerConfig,
    state: ListenerState = .await_induction,
    caller_socket_id: u32 = 0,
    caller_initial_sequence: u32 = 0,
    caller_address: [4]u32 = @splat(0),
    cookie: u32 = 0,
    local_receive_delay_ms: u16 = 0,
    peer_receive_delay_ms: u16 = 0,
    receive_key: ?srt_crypto.KeyMaterial = null,
    transmit_key: ?srt_crypto.KeyMaterial = null,

    pub fn init(config: ListenerConfig) HandshakeError!ListenerHandshake {
        try config.validate();
        return .{
            .config = config,
            .local_receive_delay_ms = config.receiver_delay_ms,
            .peer_receive_delay_ms = config.sender_delay_ms,
        };
    }

    pub fn deinit(self: *ListenerHandshake) void {
        if (self.receive_key) |*key| key.deinit();
        if (self.transmit_key) |*key| key.deinit();
        self.* = undefined;
    }

    pub fn receiveKeyMaterial(
        self: *const ListenerHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.receive_key) |*key| return key;
        return null;
    }

    pub fn transmitKeyMaterial(
        self: *const ListenerHandshake,
    ) ?*const srt_crypto.KeyMaterial {
        if (self.transmit_key) |*key| return key;
        return null;
    }

    pub fn localReceiveDelayMs(self: *const ListenerHandshake) u16 {
        return self.local_receive_delay_ms;
    }

    pub fn peerReceiveDelayMs(self: *const ListenerHandshake) u16 {
        return self.peer_receive_delay_ms;
    }

    pub fn handle(
        self: *ListenerHandshake,
        allocator: std.mem.Allocator,
        input: []const u8,
        peer_address: [4]u32,
        timestamp_minute: u64,
    ) (HandshakeError || std.mem.Allocator.Error)!AcceptedHandshake {
        if (self.state == .established or self.state == .rejected) return error.HandshakeState;
        const destination = if (self.state == .await_induction)
            0
        else
            self.config.local_socket_id;
        const packet = try parseControlHandshake(
            input,
            destination,
            self.state == .await_conclusion,
        );
        var handshake = try parseHandshakeCif(packet.control.payload);
        defer handshake.deinit();
        const timestamp = std.mem.readInt(u32, input[srt.header_length - 8 ..][0..4], .big);
        switch (self.state) {
            .await_induction => return self.handleInduction(
                allocator,
                &handshake,
                peer_address,
                timestamp_minute,
                timestamp,
            ),
            .await_conclusion => return self.handleConclusion(
                allocator,
                &handshake,
                peer_address,
                timestamp_minute,
                timestamp,
            ),
            else => return error.HandshakeState,
        }
    }

    pub fn renderRejection(
        self: *ListenerHandshake,
        allocator: std.mem.Allocator,
        timestamp_microseconds: u32,
    ) (HandshakeError || std.mem.Allocator.Error)![]u8 {
        if (self.state != .established or self.caller_socket_id == 0) {
            return error.HandshakeState;
        }
        const rejection: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 1,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .done,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = 0,
            .peer_address = self.caller_address,
        };
        const wire = try encodeHandshakePacket(
            allocator,
            rejection,
            timestamp_microseconds,
            self.caller_socket_id,
        );
        self.state = .rejected;
        return wire;
    }

    fn handleInduction(
        self: *ListenerHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        peer_address: [4]u32,
        timestamp_minute: u64,
        timestamp: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!AcceptedHandshake {
        if (handshake.type != .induction or handshake.version != protocol_version_4 or
            handshake.extension_field != 2 or handshake.syn_cookie != 0 or
            handshake.socket_id == 0 or handshake.extension_count != 0)
        {
            return error.InvalidHandshake;
        }
        self.state = .await_conclusion;
        self.caller_socket_id = handshake.socket_id;
        self.caller_initial_sequence = handshake.initial_sequence;
        self.caller_address = peer_address;
        self.cookie = self.computeCookie(peer_address, timestamp_minute);
        const response: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = induction_magic,
            .initial_sequence = handshake.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .induction,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = self.cookie,
            .peer_address = peer_address,
        };
        const wire = try encodeHandshakePacket(allocator, response, timestamp, handshake.socket_id);
        return .{ .caller_socket_id = handshake.socket_id, .stream_id = null, .wire = wire };
    }

    fn handleConclusion(
        self: *ListenerHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        peer_address: [4]u32,
        timestamp_minute: u64,
        timestamp: u32,
    ) (HandshakeError || std.mem.Allocator.Error)!AcceptedHandshake {
        if (handshake.type != .conclusion or handshake.version != protocol_version_5 or
            handshake.socket_id != self.caller_socket_id)
        {
            return error.InvalidHandshake;
        }
        // The CIF peer address is the sender's view of its peer, not a
        // trusted claim about the UDP source. The SYN cookie binds the
        // observed source address to this handshake transaction.
        if (handshake.syn_cookie != self.computeCookie(peer_address, timestamp_minute)) {
            self.state = .rejected;
            return error.CookieMismatch;
        }
        if ((handshake.extension_field & 1) == 0) return error.InvalidHandshake;
        const capability_extension = handshake.findExtension(.handshake_request) orelse
            return error.InvalidHandshake;
        if (capability_extension.content.len != handshake_extension_length) {
            return error.InvalidHandshake;
        }
        const peer_flags = readU32(capability_extension.content[4..8]);
        const peer_supports_secdist = (peer_flags & secdist_flag) != 0;
        applyRequestDelays(
            &self.local_receive_delay_ms,
            &self.peer_receive_delay_ms,
            peer_flags,
            readCapabilityDelays(capability_extension.content),
        );
        const encrypted = self.config.passphrase != null;
        if (encrypted) {
            if (handshake.encryption != self.config.advertised_cipher or
                (handshake.extension_field & 2) == 0)
            {
                return error.InvalidHandshake;
            }
        } else if (handshake.encryption != .none or
            (handshake.extension_field & 2) != 0 or
            handshake.findExtension(.key_material_request) != null)
        {
            return error.EncryptionRequired;
        }
        const capabilities = buildCapabilities(
            0x0000_003f |
                (if (encrypted and peer_supports_secdist) secdist_flag else 0),
            self.local_receive_delay_ms,
            self.peer_receive_delay_ms,
        );
        var response_extensions: [max_extensions]Extension = undefined;
        response_extensions[0] = .{
            .type = .handshake_response,
            .content = &capabilities,
        };
        var km_response: ?[]u8 = null;
        defer if (km_response) |wire| allocator.free(wire);
        var response_extension_field: u16 = 1;
        var response_extension_count: usize = 1;
        if (encrypted) {
            const request_km = handshake.findExtension(.key_material_request) orelse
                return error.InvalidHandshake;
            var parsed = srt_crypto.decodeKeyMaterial(
                allocator,
                request_km.content,
                self.config.passphrase.?,
            ) catch |err| switch (err) {
                error.BadSecret => return self.renderKeyMaterialError(
                    allocator,
                    handshake,
                    peer_address,
                    timestamp,
                    .bad_secret,
                    peer_supports_secdist,
                ),
                error.UnsupportedCryptoMode,
                error.UnsupportedCipher,
                => return self.renderKeyMaterialError(
                    allocator,
                    handshake,
                    peer_address,
                    timestamp,
                    .bad_crypto_mode,
                    peer_supports_secdist,
                ),
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidHandshake,
            };
            defer parsed.deinit();
            if (parsed.material.cipher != handshake.encryption) {
                return self.renderKeyMaterialError(
                    allocator,
                    handshake,
                    peer_address,
                    timestamp,
                    .bad_crypto_mode,
                    peer_supports_secdist,
                );
            }
            if (self.receive_key) |*existing| existing.deinit();
            self.receive_key = parsed.material;
            const wire = if (peer_supports_secdist) blk: {
                self.transmit_key = try srt_crypto.KeyMaterial.generate(
                    self.config.advertised_cipher,
                    self.config.random.?,
                );
                break :blk try srt_crypto.encodeKeyMaterial(
                    allocator,
                    &self.transmit_key.?,
                    self.config.passphrase.?,
                );
            } else blk: {
                // Legacy libsrt 1.5.x peers clone the caller's key for both
                // directions and require KMRSP to echo the submitted KM.
                self.transmit_key = parsed.material;
                break :blk try allocator.dupe(u8, request_km.content);
            };
            km_response = wire;
            response_extensions[1] = .{
                .type = .key_material_response,
                .content = wire,
            };
            response_extension_field = 1 | 2;
            response_extension_count = 2;
        }
        const response: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = response_extension_field,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .conclusion,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = 0,
            .peer_address = peer_address,
            .extension_storage = response_extensions,
            .extension_count = response_extension_count,
        };
        const stream_id = if (handshake.findExtension(.stream_id)) |extension|
            try decodeStreamIdExtension(allocator, extension.content)
        else
            null;
        errdefer if (stream_id) |id| allocator.free(id);
        const wire = try encodeHandshakePacket(allocator, response, timestamp, handshake.socket_id);
        self.state = .established;
        return .{ .caller_socket_id = handshake.socket_id, .stream_id = stream_id, .wire = wire };
    }

    fn renderKeyMaterialError(
        self: *ListenerHandshake,
        allocator: std.mem.Allocator,
        handshake: *const Handshake,
        peer_address: [4]u32,
        timestamp: u32,
        state: srt_crypto.KmState,
        peer_supports_secdist: bool,
    ) (HandshakeError || std.mem.Allocator.Error)!AcceptedHandshake {
        const capabilities = buildCapabilities(
            0x0000_003f | (if (peer_supports_secdist) secdist_flag else 0),
            self.local_receive_delay_ms,
            self.peer_receive_delay_ms,
        );
        const error_wire = try srt_crypto.encodeKeyMaterialError(
            allocator,
            state,
        );
        defer allocator.free(error_wire);
        var response_extensions: [max_extensions]Extension = undefined;
        response_extensions[0] = .{
            .type = .handshake_response,
            .content = &capabilities,
        };
        response_extensions[1] = .{
            .type = .key_material_response,
            .content = error_wire,
        };
        const response: Handshake = .{
            .version = protocol_version_5,
            .encryption = self.config.advertised_cipher,
            .extension_field = 1 | 2,
            .initial_sequence = self.config.initial_sequence,
            .maximum_transmission_unit = self.config.maximum_transmission_unit,
            .maximum_flow_window = self.config.maximum_flow_window,
            .type = .conclusion,
            .socket_id = self.config.local_socket_id,
            .syn_cookie = 0,
            .peer_address = peer_address,
            .extension_storage = response_extensions,
            .extension_count = 2,
        };
        const wire = try encodeHandshakePacket(
            allocator,
            response,
            timestamp,
            handshake.socket_id,
        );
        self.state = .rejected;
        return .{
            .caller_socket_id = handshake.socket_id,
            .stream_id = null,
            .wire = wire,
        };
    }

    fn computeCookie(
        self: *const ListenerHandshake,
        peer_address: [4]u32,
        timestamp_minute: u64,
    ) u32 {
        var context: [38]u8 = undefined;
        inline for (self.config.local_address, 0..) |word, index| {
            std.mem.writeInt(u32, context[index * 4 ..][0..4], word, .big);
        }
        std.mem.writeInt(u16, context[16..18], self.config.local_port, .big);
        inline for (peer_address, 0..) |word, index| {
            std.mem.writeInt(u32, context[18 + index * 4 ..][0..4], word, .big);
        }
        std.mem.writeInt(u32, context[18 + 16 ..][0..4], @truncate(timestamp_minute), .little);
        var digest: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&digest, &context, self.config.cookie_secret);
        return std.mem.readInt(u32, digest[0..4], .big);
    }
};

fn validateHandshake(handshake: *const Handshake) HandshakeError!void {
    if (handshake.initial_sequence >= srt.sequence_modulus) return error.InvalidHandshake;
    if (handshake.maximum_transmission_unit < srt.header_length or
        handshake.maximum_transmission_unit > srt.max_mtu) return error.InvalidHandshake;
    if (handshake.maximum_flow_window == 0 or handshake.maximum_flow_window > max_flow_window) {
        return error.InvalidHandshake;
    }
    var content_bytes: usize = 0;
    for (handshake.extensions()) |extension| {
        if (extension.content.len % 4 != 0 or
            extension.content.len == 0)
        {
            return error.InvalidHandshake;
        }
        content_bytes += extension.content.len + 4;
    }
    if (content_bytes > max_extension_bytes) return error.InvalidHandshake;
}

fn appendU32(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u32,
) std.mem.Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try output.appendSlice(allocator, &bytes);
}

fn readU32(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

fn testListener() !ListenerHandshake {
    return ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
    });
}

test "SRT listener completes caller induction and conclusion" {
    const allocator = std.testing.allocator;
    var listener = try testListener();
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    const induction: Handshake = .{
        .version = protocol_version_4,
        .encryption = .none,
        .extension_field = 2,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .type = .induction,
        .socket_id = 0x1111_1111,
        .syn_cookie = 0,
        .peer_address = peer_address,
    };
    const request = try encodeHandshakePacket(allocator, induction, 1000, 0);
    defer allocator.free(request);
    const induction_reply = try listener.handle(allocator, request, peer_address, 100);
    defer allocator.free(induction_reply.wire);
    try std.testing.expectEqual(ListenerState.await_conclusion, listener.state);
    var reply = try parseHandshakePacket(induction_reply.wire, allocator, induction.socket_id);
    defer reply.deinit();
    try std.testing.expectEqual(protocol_version_5, reply.version);
    try std.testing.expectEqual(induction_magic, reply.extension_field);
    try std.testing.expectEqual(listener.cookie, reply.syn_cookie);

    const stream_id = "rivulet/acme/live/news-1?role=publisher";
    const stream_extension = try encodeStreamIdExtension(allocator, stream_id);
    defer allocator.free(stream_extension);
    var extensions: [max_extensions]Extension = undefined;
    extensions[0] = .{ .type = .stream_id, .content = stream_extension };
    const capabilities = buildCapabilities(0x0000_003f, 120, 120);
    extensions[1] = .{
        .type = .handshake_request,
        .content = &capabilities,
    };
    const conclusion: Handshake = .{
        .version = protocol_version_5,
        .encryption = .none,
        .extension_field = 1 | 4,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .type = .conclusion,
        .socket_id = 0x1111_1111,
        .syn_cookie = listener.cookie,
        .peer_address = peer_address,
        .extension_storage = extensions,
        .extension_count = 2,
    };
    const conclusion_request = try encodeHandshakePacket(
        allocator,
        conclusion,
        2000,
        0,
    );
    defer allocator.free(conclusion_request);
    var accepted = try listener.handle(allocator, conclusion_request, peer_address, 100);
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(ListenerState.established, listener.state);
    try std.testing.expectEqual(listener.caller_socket_id, accepted.caller_socket_id);
    try std.testing.expectEqualStrings(stream_id, accepted.stream_id.?);
    var confirmation = try parseHandshakePacket(
        accepted.wire,
        allocator,
        accepted.caller_socket_id,
    );
    defer confirmation.deinit();
    try std.testing.expectEqual(HandshakeType.conclusion, confirmation.type);
    const response_capabilities = confirmation.findExtension(.handshake_response).?;
    try std.testing.expectEqual(
        handshake_extension_length,
        response_capabilities.content.len,
    );
    try std.testing.expectEqual(
        srt_library_version,
        readU32(response_capabilities.content[0..4]),
    );
}

test "SRT listener accepts conclusion whose CIF peer is the listener" {
    const allocator = std.testing.allocator;
    const caller_address = [4]u32{ 0x0a00_0001, 0, 0, 0 };
    const listener_address = [4]u32{ 0x0a00_0002, 0, 0, 0 };
    var caller = try testCaller("rivulet/acme/live/cross-host");
    defer caller.deinit();
    var listener = try ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = listener_address,
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
    });
    defer listener.deinit();

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_reply = try listener.handle(
        allocator,
        induction.wire,
        caller_address,
        1,
    );
    defer induction_reply.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_reply.wire,
        listener_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);

    var parsed_conclusion = try parseHandshakePacket(
        conclusion.wire,
        allocator,
        listener.config.local_socket_id,
    );
    defer parsed_conclusion.deinit();
    try std.testing.expectEqual(listener_address, parsed_conclusion.peer_address);

    var accepted = try listener.handle(
        allocator,
        conclusion.wire,
        caller_address,
        1,
    );
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(ListenerState.established, listener.state);
    try std.testing.expectEqualStrings(
        "rivulet/acme/live/cross-host",
        accepted.stream_id.?,
    );
}

test "SRT handshake validates stream extension, cookie and state" {
    const allocator = std.testing.allocator;
    const encoded = try encodeStreamIdExtension(
        allocator,
        "rivulet/acme/live/news-1?role=publisher",
    );
    defer allocator.free(encoded);
    const decoded = try decodeStreamIdExtension(allocator, encoded);
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings("rivulet/acme/live/news-1?role=publisher", decoded);

    const official_wire = [_]u8{ 'D', 'C', 'B', 'A', 0, 0, 'F', 'E' };
    const official_decoded = try decodeStreamIdExtension(
        allocator,
        &official_wire,
    );
    defer allocator.free(official_decoded);
    try std.testing.expectEqualStrings("ABCDEF", official_decoded);
    const encoded_abcdef = try encodeStreamIdExtension(allocator, "ABCDEF");
    defer allocator.free(encoded_abcdef);
    try std.testing.expectEqualSlices(u8, &official_wire, encoded_abcdef);

    var listener = try testListener();
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    const induction: Handshake = .{
        .version = protocol_version_4,
        .encryption = .none,
        .extension_field = 2,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .type = .induction,
        .socket_id = 0x1111_1111,
        .syn_cookie = 0,
        .peer_address = peer_address,
    };
    const request = try encodeHandshakePacket(allocator, induction, 1000, 0);
    defer allocator.free(request);
    const induction_reply = try listener.handle(allocator, request, peer_address, 100);
    defer allocator.free(induction_reply.wire);
    const bad_conclusion: Handshake = .{
        .version = protocol_version_5,
        .encryption = .none,
        .extension_field = 4,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .type = .conclusion,
        .socket_id = 0x1111_1111,
        .syn_cookie = listener.cookie +% 1,
        .peer_address = peer_address,
    };
    const bad_wire = try encodeHandshakePacket(
        allocator,
        bad_conclusion,
        2000,
        listener.config.local_socket_id,
    );
    defer allocator.free(bad_wire);
    try std.testing.expectError(
        error.CookieMismatch,
        listener.handle(allocator, bad_wire, peer_address, 100),
    );
    try std.testing.expectEqual(ListenerState.rejected, listener.state);
    try std.testing.expectError(
        error.HandshakeState,
        listener.handle(allocator, request, peer_address, 101),
    );
}

fn testCaller(stream_id: []const u8) !CallerHandshake {
    return CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
}

fn testListenerInstance() !ListenerHandshake {
    return ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .initial_sequence = 500,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
    });
}

test "SRT caller and listener complete induction, stream-id and conclusion" {
    const allocator = std.testing.allocator;
    var caller = try testCaller("rivulet/acme/live/news-1?role=publisher");
    defer caller.deinit();
    var listener = try testListenerInstance();
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    try std.testing.expectEqual(CallerState.await_induction, caller.state);
    try std.testing.expectEqual(@as(u32, 0), induction.destination_socket_id);

    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    try std.testing.expectEqual(ListenerState.await_conclusion, listener.state);

    var listener_induction = try caller.handleResponse(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
    );
    defer if (listener_induction) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(CallerState.await_conclusion, caller.state);
    try std.testing.expectEqual(listener.config.local_socket_id, caller.listener_socket_id);
    try std.testing.expect(listener_induction != null);
    try std.testing.expectEqual(
        listener.config.local_socket_id,
        listener_induction.?.destination_socket_id,
    );

    var accepted = try listener.handle(allocator, listener_induction.?.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(ListenerState.established, listener.state);
    try std.testing.expectEqualStrings(
        "rivulet/acme/live/news-1?role=publisher",
        accepted.stream_id.?,
    );

    const response = try caller.handleResponse(allocator, accepted.wire, peer_address, 300, 300);
    try std.testing.expect(response == null);
    try std.testing.expectEqual(CallerState.established, caller.state);
    const negotiated = caller.negotiated().?;
    try std.testing.expectEqual(@as(u32, 0x5352_5400), negotiated.listener_socket_id);
    try std.testing.expectEqual(@as(u32, 100), negotiated.initial_sequence);
    try std.testing.expectEqual(@as(u32, 500), negotiated.listener_initial_sequence);
    try std.testing.expectEqual(Cipher.aes_128, negotiated.encryption);
}

test "SRT HSREQ and HSRSP negotiate configured TSBPD delays" {
    const allocator = std.testing.allocator;
    var caller = try CallerHandshake.init(.{
        .caller_socket_id = 0x1111_2222,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = "rivulet/acme/live/delay",
        .advertised_cipher = .none,
        .receiver_delay_ms = 160,
        .sender_delay_ms = 250,
    });
    defer caller.deinit();
    var listener = try ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
        .receiver_delay_ms = 90,
        .sender_delay_ms = 200,
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer induction_reply.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var request = try parseHandshakePacket(
        conclusion.wire,
        allocator,
        listener.config.local_socket_id,
    );
    defer request.deinit();
    const request_caps = request.findExtension(.handshake_request).?;
    try std.testing.expectEqual(
        @as(u16, 160),
        std.mem.readInt(u16, request_caps.content[8..10], .big),
    );
    try std.testing.expectEqual(
        @as(u16, 250),
        std.mem.readInt(u16, request_caps.content[10..12], .big),
    );

    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 250), listener.localReceiveDelayMs());
    try std.testing.expectEqual(@as(u16, 200), listener.peerReceiveDelayMs());
    var response = try parseHandshakePacket(
        accepted.wire,
        allocator,
        caller.config.caller_socket_id,
    );
    defer response.deinit();
    const response_caps = response.findExtension(.handshake_response).?;
    try std.testing.expectEqual(
        @as(u16, 250),
        std.mem.readInt(u16, response_caps.content[8..10], .big),
    );
    try std.testing.expectEqual(
        @as(u16, 200),
        std.mem.readInt(u16, response_caps.content[10..12], .big),
    );
    try std.testing.expect((try caller.handleResponse(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
    )) == null);
    try std.testing.expectEqual(@as(u16, 200), caller.localReceiveDelayMs());
    try std.testing.expectEqual(@as(u16, 250), caller.peerReceiveDelayMs());
}

test "SRT encrypted caller and listener negotiate independent direction keys" {
    const allocator = std.testing.allocator;
    var caller_random = std.Random.DefaultPrng.init(0x5345_4355);
    var listener_random = std.Random.DefaultPrng.init(0x5345_4356);
    var caller = try CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = "rivulet/acme/live/encrypted?role=publisher",
        .advertised_cipher = .aes_256,
        .passphrase = "correct horse battery staple",
        .random = caller_random.random(),
    });
    defer caller.deinit();
    var listener = try ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_256,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
        .passphrase = "correct horse battery staple",
        .random = listener_random.random(),
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_reply = try listener.handle(
        allocator,
        induction.wire,
        peer_address,
        1,
    );
    defer induction_reply.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var request = try parseHandshakePacket(
        conclusion.wire,
        allocator,
        listener.config.local_socket_id,
    );
    defer request.deinit();
    try std.testing.expectEqual(@as(u16, 1 | 2 | 4), request.extension_field);
    const capabilities = request.findExtension(.handshake_request).?;
    try std.testing.expect(
        (readU32(capabilities.content[4..8]) & secdist_flag) != 0,
    );
    try std.testing.expect(request.findExtension(.key_material_request) != null);

    var accepted = try listener.handle(
        allocator,
        conclusion.wire,
        peer_address,
        1,
    );
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(ListenerState.established, listener.state);
    const response = try caller.handleResponse(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(response == null);
    try std.testing.expectEqual(CallerState.established, caller.state);

    const caller_tx = caller.transmitKeyMaterial().?;
    const caller_rx = caller.receiveKeyMaterial().?;
    const listener_rx = listener.receiveKeyMaterial().?;
    const listener_tx = listener.transmitKeyMaterial().?;
    try std.testing.expect(caller_tx.eql(listener_rx));
    try std.testing.expect(caller_rx.eql(listener_tx));
    try std.testing.expect(!caller_tx.eql(caller_rx));
    try std.testing.expect(!listener_tx.eql(listener_rx));
}

test "SRT encrypted handshake rejects a wrong passphrase and AES-192" {
    const allocator = std.testing.allocator;
    var caller_random = std.Random.DefaultPrng.init(0x5345_4357);
    var listener_random = std.Random.DefaultPrng.init(0x5345_4358);
    var caller = try CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = "rivulet/acme/live/encrypted?role=publisher",
        .advertised_cipher = .aes_128,
        .passphrase = "right secret",
        .random = caller_random.random(),
    });
    defer caller.deinit();
    var listener = try ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "phase5-cookie-secret",
        .passphrase = "wrong secret",
        .random = listener_random.random(),
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_reply = try listener.handle(
        allocator,
        induction.wire,
        peer_address,
        1,
    );
    defer induction_reply.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var rejected = try listener.handle(
        allocator,
        conclusion.wire,
        peer_address,
        1,
    );
    defer rejected.deinit(allocator);
    try std.testing.expectEqual(ListenerState.rejected, listener.state);
    try std.testing.expectError(
        error.BadSecret,
        caller.handleResponse(
            allocator,
            rejected.wire,
            peer_address,
            300,
            300,
        ),
    );

    var unsupported = CallerConfig{
        .caller_socket_id = 0x1212_1212,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = "unsupported",
        .advertised_cipher = .aes_192,
        .passphrase = "secret",
        .random = caller_random.random(),
    };
    try std.testing.expectError(
        error.UnsupportedCipher,
        unsupported.validate(),
    );
}

test "SRT listener emits DONE and caller rejects immediately" {
    const allocator = std.testing.allocator;
    var caller = try testCaller("rivulet/acme/live/rejected?role=publisher");
    defer caller.deinit();
    var listener = try testListenerInstance();
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    accepted.deinit(allocator);
    try std.testing.expectEqual(ListenerState.established, listener.state);
    try std.testing.expectEqual(CallerState.await_conclusion, caller.state);

    const rejection_wire = try listener.renderRejection(allocator, 300);
    defer allocator.free(rejection_wire);
    try std.testing.expectEqual(ListenerState.rejected, listener.state);
    try std.testing.expectError(
        error.HandshakeState,
        listener.renderRejection(allocator, 301),
    );
    const response = try caller.handleResponse(
        allocator,
        rejection_wire,
        peer_address,
        400,
        400,
    );
    try std.testing.expect(response == null);
    try std.testing.expectEqual(CallerState.rejected, caller.state);
}

test "SRT caller rejects listener state and protocol violations" {
    const allocator = std.testing.allocator;
    var caller = try testCaller("rivulet/acme/live/news-1");
    defer caller.deinit();
    try std.testing.expectError(
        error.HandshakeState,
        caller.handleResponse(allocator, &.{}, .{ 1, 0, 0, 0 }, 0, 0),
    );

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener = try testListenerInstance();
    defer listener.deinit();
    var reply = try listener.handle(allocator, induction.wire, .{ 0xc000_0202, 0, 0, 0 }, 1);
    defer reply.deinit(allocator);

    var accepted_induction = try caller.handleResponse(
        allocator,
        reply.wire,
        .{ 0xc000_0202, 0, 0, 0 },
        200,
        200,
    );
    defer if (accepted_induction) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(CallerState.await_conclusion, caller.state);
    try std.testing.expectError(error.HandshakeState, caller.start(allocator, 250, 250));
    try std.testing.expectEqual(CallerState.await_conclusion, caller.state);
}

fn testRendezvous(id: u32, cookie: u32, initial_sequence: u32) !RendezvousHandshake {
    return RendezvousHandshake.init(.{
        .local_socket_id = id,
        .initial_sequence = initial_sequence,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .local_cookie = cookie,
        .advertised_cipher = .none,
    });
}

test "SRT rendezvous completes serial wavehand, conclusion and agreement" {
    const allocator = std.testing.allocator;
    var alice = try testRendezvous(0x5255_0001, 0x8000_0001, 100);
    defer alice.deinit();
    var bob = try testRendezvous(0x5255_0002, 0x4000_0001, 200);
    defer bob.deinit();

    var alice_wave = try alice.start(allocator, 0, 100);
    defer alice_wave.deinit(allocator);
    var bob_wave = try bob.start(allocator, 0, 110);
    defer bob_wave.deinit(allocator);

    var alice_conclusion = try alice.handle(allocator, bob_wave.wire, 120, 120);
    defer if (alice_conclusion) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.attention, alice.state);
    try std.testing.expectEqual(RendezvousRole.initiator, alice.role.?);
    try std.testing.expect(alice_conclusion != null);

    var bob_conclusion = try bob.handle(allocator, alice_wave.wire, 130, 130);
    defer if (bob_conclusion) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.attention, bob.state);
    try std.testing.expectEqual(RendezvousRole.responder, bob.role.?);
    try std.testing.expect(bob_conclusion != null);

    var alice_second_conclusion = try alice.handle(allocator, bob_conclusion.?.wire, 140, 140);
    defer if (alice_second_conclusion) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.initiated, alice.state);
    try std.testing.expect(alice_second_conclusion != null);

    var bob_hsrsp = try bob.handle(allocator, alice_second_conclusion.?.wire, 145, 145);
    defer if (bob_hsrsp) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.initiated, bob.state);
    try std.testing.expect(bob_hsrsp != null);

    var alice_agreement = try alice.handle(allocator, bob_hsrsp.?.wire, 150, 150);
    defer if (alice_agreement) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.connected, alice.state);
    try std.testing.expect(alice_agreement != null);
    const bob_parsed_agreement = try allocator.dupe(u8, alice_agreement.?.wire);
    defer allocator.free(bob_parsed_agreement);
    @memcpy(bob_parsed_agreement, alice_agreement.?.wire);
    const bob_connected = try bob.handle(allocator, bob_parsed_agreement, 150, 150);
    try std.testing.expect(bob_connected == null);
    try std.testing.expectEqual(RendezvousState.connected, bob.state);
}

test "SRT rendezvous negotiates independent AES-256 direction keys" {
    const allocator = std.testing.allocator;
    var alice_random = std.Random.DefaultPrng.init(0x5245_4456);
    var bob_random = std.Random.DefaultPrng.init(0x5245_4457);
    var alice = try RendezvousHandshake.init(.{
        .local_socket_id = 0x5255_0001,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .local_cookie = 0x8000_0001,
        .advertised_cipher = .aes_256,
        .passphrase = "rendezvous secret",
        .random = alice_random.random(),
    });
    defer alice.deinit();
    var bob = try RendezvousHandshake.init(.{
        .local_socket_id = 0x5255_0002,
        .initial_sequence = 200,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .local_cookie = 0x4000_0001,
        .advertised_cipher = .aes_256,
        .passphrase = "rendezvous secret",
        .random = bob_random.random(),
    });
    defer bob.deinit();

    var alice_wave = try alice.start(allocator, 0, 100);
    defer alice_wave.deinit(allocator);
    var bob_wave = try bob.start(allocator, 0, 110);
    defer bob_wave.deinit(allocator);

    var alice_conclusion = try alice.handle(allocator, bob_wave.wire, 120, 120);
    defer if (alice_conclusion) |*wire| wire.deinit(allocator);
    var bob_conclusion = try bob.handle(allocator, alice_wave.wire, 130, 130);
    defer if (bob_conclusion) |*wire| wire.deinit(allocator);
    var alice_second = try alice.handle(
        allocator,
        bob_conclusion.?.wire,
        140,
        140,
    );
    defer if (alice_second) |*wire| wire.deinit(allocator);
    var bob_response = try bob.handle(
        allocator,
        alice_second.?.wire,
        145,
        145,
    );
    defer if (bob_response) |*wire| wire.deinit(allocator);
    var alice_agreement = try alice.handle(
        allocator,
        bob_response.?.wire,
        150,
        150,
    );
    defer if (alice_agreement) |*wire| wire.deinit(allocator);
    const agreement_copy = try allocator.dupe(u8, alice_agreement.?.wire);
    defer allocator.free(agreement_copy);
    const bob_connected = try bob.handle(allocator, agreement_copy, 150, 150);
    try std.testing.expect(bob_connected == null);
    try std.testing.expectEqual(RendezvousState.connected, alice.state);
    try std.testing.expectEqual(RendezvousState.connected, bob.state);

    const alice_tx = alice.transmitKeyMaterial().?;
    const alice_rx = alice.receiveKeyMaterial().?;
    const bob_tx = bob.transmitKeyMaterial().?;
    const bob_rx = bob.receiveKeyMaterial().?;
    try std.testing.expect(alice_tx.eql(bob_rx));
    try std.testing.expect(alice_rx.eql(bob_tx));
    try std.testing.expect(!alice_tx.eql(alice_rx));
}

test "SRT rendezvous responder answers repeated HSREQ while initiated" {
    const allocator = std.testing.allocator;
    var initiator = try testRendezvous(0x5255_0001, 0x8000_0001, 100);
    defer initiator.deinit();
    var responder = try testRendezvous(0x5255_0002, 0x4000_0001, 200);
    defer responder.deinit();

    var initiator_wave = try initiator.start(allocator, 0, 100);
    defer initiator_wave.deinit(allocator);
    var responder_wave = try responder.start(allocator, 0, 110);
    defer responder_wave.deinit(allocator);

    var initiator_conclusion = try initiator.handle(allocator, responder_wave.wire, 120, 120);
    defer if (initiator_conclusion) |*wire| wire.deinit(allocator);
    var responder_empty = try responder.handle(allocator, initiator_wave.wire, 130, 130);
    defer if (responder_empty) |*wire| wire.deinit(allocator);

    var hsrsp = try responder.handle(allocator, initiator_conclusion.?.wire, 140, 140);
    defer if (hsrsp) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.initiated, responder.state);
    try std.testing.expect(hsrsp != null);

    var repeat_hsrsp = try responder.handle(allocator, initiator_conclusion.?.wire, 150, 150);
    defer if (repeat_hsrsp) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.initiated, responder.state);
    try std.testing.expect(repeat_hsrsp != null);
}

test "SRT rendezvous cookie helper is deterministic and endpoint sensitive" {
    const local_address = [4]u32{ 0x7f00_0001, 0, 0, 0 };
    const peer_address = [4]u32{ 0x7f00_0002, 0, 0, 0 };
    const first = rendezvousCookie(local_address, 9710, peer_address, 9720, 60, "secret");
    const second = rendezvousCookie(local_address, 9710, peer_address, 9720, 60, "secret");
    const changed = rendezvousCookie(local_address, 9710, peer_address, 9720, 120, "secret");
    try std.testing.expectEqual(first, second);
    try std.testing.expect(changed != first);
}

test "SRT caller handshake retransmits induction with exponential backoff" {
    const allocator = std.testing.allocator;
    var caller = try testCaller("rivulet/acme/live/news-1");
    defer caller.deinit();
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), caller.handshake_attempts);
    try std.testing.expectEqual(@as(u64, 250_000), caller.retry_deadline_us.?);
    try std.testing.expectEqual(@as(u32, 500_000), caller.retry_timeout_us);
    try std.testing.expectError(error.HandshakeNotDue, caller.retry(allocator, 249_999, 101));

    var first_retry = try caller.retry(allocator, 250_000, 101);
    defer first_retry.?.deinit(allocator);
    try std.testing.expectEqual(CallerState.await_induction, first_retry.?.state);
    try std.testing.expectEqual(@as(u32, 0), first_retry.?.destination_socket_id);
    var second_retry = try caller.retry(allocator, 750_000, 102);
    defer second_retry.?.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 3), caller.handshake_attempts);
    try std.testing.expectEqual(@as(u64, 1_750_000), caller.retry_deadline_us.?);

    var listener = try testListenerInstance();
    defer listener.deinit();
    var listener_reply = try listener.handle(
        allocator,
        second_retry.?.wire,
        .{ 0xc000_0202, 0, 0, 0 },
        1,
    );
    defer listener_reply.deinit(allocator);
    var conclusion = try caller.handleResponse(
        allocator,
        listener_reply.wire,
        .{ 0xc000_0202, 0, 0, 0 },
        1_000_000,
        1_000_000,
    );
    defer if (conclusion) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), caller.handshake_attempts);
    try std.testing.expectEqual(@as(u64, 1_250_000), caller.retry_deadline_us.?);
    try std.testing.expectEqual(CallerState.await_conclusion, caller.state);
}

test "SRT caller rejects handshake after bounded retransmission attempts" {
    const allocator = std.testing.allocator;
    var caller = try testCaller("rivulet/acme/live/news-1");
    defer caller.deinit();
    var wire = try caller.start(allocator, 0, 100);
    defer wire.deinit(allocator);
    const deadlines = [_]u64{ 250_000, 750_000, 1_750_000, 3_750_000 };
    for (deadlines) |deadline| {
        var retry_wire = try caller.retry(allocator, deadline, 101);
        defer retry_wire.?.deinit(allocator);
    }
    try std.testing.expectEqual(@as(u32, 5), caller.handshake_attempts);
    try std.testing.expectError(
        error.HandshakeAttemptsExhausted,
        caller.retry(allocator, 8_250_000, 102),
    );
    try std.testing.expectEqual(CallerState.rejected, caller.state);
    try std.testing.expect(caller.retry_deadline_us == null);
}

test "SRT rendezvous retries wavehand with exponential backoff" {
    const allocator = std.testing.allocator;
    var peer = try testRendezvous(0x5255_0002, 0x4000_0001, 200);
    defer peer.deinit();
    var local = try RendezvousHandshake.init(.{
        .local_socket_id = 0x5255_0001,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .local_cookie = 0x8000_0001,
        .retry_timeout_us = 250_000,
    });
    defer local.deinit();
    var wave = try local.start(allocator, 0, 100);
    defer wave.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), local.handshake_attempts);
    try std.testing.expectError(error.HandshakeNotDue, local.retry(allocator, 249_999, 101));

    var first_retry = try local.retry(allocator, 250_000, 101);
    defer first_retry.deinit(allocator);
    try std.testing.expectEqual(RendezvousState.waving, first_retry.state);
    try std.testing.expectEqual(@as(u32, 2), local.handshake_attempts);
    var second_retry = try local.retry(allocator, 750_000, 102);
    defer second_retry.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 1_750_000), local.retry_deadline_us.?);

    var peer_wave = try peer.start(allocator, 0, 110);
    defer peer_wave.deinit(allocator);
    var peer_wave_response = try local.handle(allocator, peer_wave.wire, 750_000, 111);
    defer if (peer_wave_response) |*wire| wire.deinit(allocator);

    var response = try peer.handle(allocator, second_retry.wire, 750_000, 102);
    defer if (response) |*wire| wire.deinit(allocator);
    var conclusion = try local.handle(allocator, response.?.wire, 750_000, 103);
    defer if (conclusion) |*wire| wire.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 5), local.handshake_attempts);
    try std.testing.expectEqual(RendezvousState.initiated, local.state);
}

test "SRT rendezvous rejects after bounded retry attempts" {
    const allocator = std.testing.allocator;
    var local = try RendezvousHandshake.init(.{
        .local_socket_id = 0x5255_0001,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .local_cookie = 0x8000_0001,
        .retry_timeout_us = 250_000,
        .maximum_attempts = 3,
    });
    defer local.deinit();
    var wave = try local.start(allocator, 0, 100);
    defer wave.deinit(allocator);
    var first = try local.retry(allocator, 250_000, 101);
    defer first.deinit(allocator);
    var second = try local.retry(allocator, 750_000, 102);
    defer second.deinit(allocator);
    try std.testing.expectError(
        error.HandshakeAttemptsExhausted,
        local.retry(allocator, 1_750_000, 103),
    );
    try std.testing.expectEqual(RendezvousState.rejected, local.state);
    try std.testing.expect(local.retry_deadline_us == null);
}
