const std = @import("std");
const rtp = @import("rivulet_rtp");
const rtcp = @import("rivulet_rtcp");

/// Bounded AES-128-GCM/AES-256-GCM SRTP and SRTCP transforms for one direction.
/// Inbound RTP uses a bounded sliding replay window and supports in-window
/// reordering/retransmission after ROC unwrapping.
pub const SrtpError = std.mem.Allocator.Error ||
    rtp.Error || rtcp.Error || std.crypto.errors.AuthenticationError || error{
    ProtocolViolation,
    PacketTooLarge,
    Truncated,
    ReplayRejected,
    InvalidKeyMaterial,
    InvalidSession,
};

pub const key_length = 16;
pub const key_length_256 = 32;
pub const salt_length = 12;
pub const tag_length = 16;
pub const maximum_packet = 1500;
pub const max_ssrc_streams = 64;
const sequence_modulus: u64 = 1 << 16;
const sequence_half = sequence_modulus / 2;
const index_modulus: u64 = 1 << 48;
const sequence_block: u64 = 1 << 16;

/// AES-GCM key material for one directional SRTP or SRTCP context.
pub const KeyMaterial = union(enum) {
    aes_128_gcm: [key_length]u8,
    aes_256_gcm: [key_length_256]u8,

    pub fn isZero(self: *const KeyMaterial) bool {
        return switch (self.*) {
            .aes_128_gcm => |*key| allZero(key),
            .aes_256_gcm => |*key| allZero(key),
        };
    }

    pub fn secureZero(self: *KeyMaterial) void {
        switch (self.*) {
            .aes_128_gcm => |*key| std.crypto.secureZero(u8, key),
            .aes_256_gcm => |*key| std.crypto.secureZero(u8, key),
        }
    }
};

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

/// Derived AES-128-GCM or AES-256-GCM session key and salt for one directional
/// context. DTLS-SRTP callers should obtain these through `webrtc_dtls_srtp`.
pub const Config = struct {
    key: KeyMaterial,
    salt: [salt_length]u8,
    replay_window_packets: u32 = 128,

    pub fn aes128(key: [key_length]u8, salt: [salt_length]u8) Config {
        return .{ .key = .{ .aes_128_gcm = key }, .salt = salt };
    }

    pub fn aes256(key: [key_length_256]u8, salt: [salt_length]u8) Config {
        return .{ .key = .{ .aes_256_gcm = key }, .salt = salt };
    }

    pub fn isZero(self: *const Config) bool {
        return self.key.isZero();
    }
};

pub const SrtpDirection = enum(u8) {
    send,
    receive,
};

const SsrcState = struct {
    ssrc: u32,
    roc: u32 = 0,
    highest_index: ?u64 = null,
    replay_window: std.DynamicBitSetUnmanaged = .{},
};

pub const SrtpRtpContext = struct {
    allocator: std.mem.Allocator,
    key: KeyMaterial,
    salt: [salt_length]u8,
    replay_window_packets: u32,
    streams: [max_ssrc_streams]?SsrcState = @splat(null),
    protected_packets: u64 = 0,
    unprotected_packets: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) SrtpError!SrtpRtpContext {
        if (config.isZero()) return error.InvalidKeyMaterial;
        if (config.replay_window_packets == 0 or config.replay_window_packets > 65_536) {
            return error.InvalidSession;
        }
        return .{
            .allocator = allocator,
            .key = config.key,
            .salt = config.salt,
            .replay_window_packets = config.replay_window_packets,
        };
    }

    pub fn deinit(self: *SrtpRtpContext) void {
        self.key.secureZero();
        std.crypto.secureZero(u8, &self.salt);
        for (&self.streams) |*entry| {
            if (entry.*) |*state| {
                state.replay_window.deinit(self.allocator);
                entry.* = null;
            }
        }
        self.* = undefined;
    }

    /// Transfers per-SSRC ROC/replay state and counters from a previous
    /// context after installing replacement key material. `self` must be a
    /// freshly initialized context; `previous` must not be used afterwards.
    pub fn adoptState(self: *SrtpRtpContext, previous: *SrtpRtpContext) void {
        self.streams = previous.streams;
        previous.streams = @splat(null);
        self.replay_window_packets = previous.replay_window_packets;
        self.protected_packets = previous.protected_packets;
        self.unprotected_packets = previous.unprotected_packets;
    }

    /// Encrypts an RTP packet. The returned buffer is:
    /// `RTP header || encrypted payload || authentication tag`.
    pub fn protectRtp(
        self: *SrtpRtpContext,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SrtpError![]u8 {
        if (input.len > maximum_packet) return error.PacketTooLarge;
        const packet = try rtp.parse(input);
        const protected_header = try parseProtectedRtpHeader(input);
        const header = input[0..protected_header.header_length];
        const plaintext = input[protected_header.header_length..];
        const state = try self.stateForSsrc(packet.ssrc);
        const resolved = try resolveSequence(state, packet.sequence);
        if (resolved.replay) return error.ReplayRejected;

        const iv = rtpIv(self.salt, packet.ssrc, resolved.roc, packet.sequence);
        const output = try allocator.alloc(u8, header.len + plaintext.len + tag_length);
        errdefer allocator.free(output);
        @memcpy(output[0..header.len], header);
        const ciphertext = output[header.len..][0..plaintext.len];
        var tag: [tag_length]u8 = undefined;
        encryptGcm(
            &self.key,
            ciphertext,
            &tag,
            plaintext,
            header,
            iv,
        );
        @memcpy(output[header.len + plaintext.len ..], &tag);
        try recordIndex(state, resolved.index);
        self.protected_packets += 1;
        return output;
    }

    /// Authenticates and decrypts a protected SRTP packet.
    pub fn unprotectRtp(
        self: *SrtpRtpContext,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SrtpError![]u8 {
        if (input.len > maximum_packet) return error.PacketTooLarge;
        const header = try parseProtectedRtpHeader(input);
        if (input.len < header.header_length + tag_length) return error.Truncated;
        const ciphertext_length = input.len -
            header.header_length - tag_length;
        const ciphertext = input[header.header_length..][0..ciphertext_length];
        const stored_tag = input[input.len - tag_length ..][0..tag_length].*;
        const state = try self.stateForSsrc(header.ssrc);
        const resolved = try resolveSequence(state, header.sequence);
        if (resolved.replay) return error.ReplayRejected;
        const iv = rtpIv(self.salt, header.ssrc, resolved.roc, header.sequence);
        const plaintext = try allocator.alloc(u8, ciphertext.len);
        errdefer allocator.free(plaintext);
        try decryptGcm(
            &self.key,
            plaintext,
            ciphertext,
            stored_tag,
            input[0..header.header_length],
            iv,
        );
        const payload_length = try plaintextPayloadLength(input[0], plaintext);
        if (payload_length == plaintext.len) {
            try recordIndex(state, resolved.index);
            self.unprotected_packets += 1;
            return plaintext;
        }
        const payload = try allocator.alloc(u8, payload_length);
        errdefer allocator.free(payload);
        @memcpy(payload, plaintext[0..payload_length]);
        try recordIndex(state, resolved.index);
        self.unprotected_packets += 1;
        allocator.free(plaintext);
        return payload;
    }

    /// Authenticates and decrypts one protected RTP datagram, returning a
    /// complete RTP packet suitable for direct transport-level processing.
    pub fn unprotectRtpDatagram(
        self: *SrtpRtpContext,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SrtpError![]u8 {
        if (input.len > maximum_packet) return error.PacketTooLarge;
        const header = try parseProtectedRtpHeader(input);
        if (input.len < header.header_length + tag_length) return error.Truncated;
        const ciphertext_length = input.len -
            header.header_length - tag_length;
        const ciphertext = input[header.header_length..][0..ciphertext_length];
        const stored_tag = input[input.len - tag_length ..][0..tag_length].*;
        const state = try self.stateForSsrc(header.ssrc);
        const resolved = try resolveSequence(state, header.sequence);
        if (resolved.replay) return error.ReplayRejected;
        const iv = rtpIv(self.salt, header.ssrc, resolved.roc, header.sequence);
        const output = try allocator.alloc(u8, header.header_length + ciphertext.len);
        errdefer allocator.free(output);
        @memcpy(output[0..header.header_length], input[0..header.header_length]);
        try decryptGcm(
            &self.key,
            output[header.header_length..],
            ciphertext,
            stored_tag,
            output[0..header.header_length],
            iv,
        );
        try recordIndex(state, resolved.index);
        self.unprotected_packets += 1;
        return output;
    }

    const ResolvedSequence = struct {
        index: u64,
        roc: u32,
        replay: bool,
    };

    pub fn rocForSsrc(self: *const SrtpRtpContext, ssrc: u32) ?u32 {
        for (&self.streams) |*entry| {
            if (entry.*) |state| {
                if (state.ssrc == ssrc) return state.roc;
            }
        }
        return null;
    }

    fn stateForSsrc(self: *SrtpRtpContext, ssrc: u32) SrtpError!*SsrcState {
        for (&self.streams) |*entry| {
            if (entry.*) |*state| {
                if (state.ssrc == ssrc) return state;
            }
        }
        for (&self.streams) |*entry| {
            if (entry.* == null) {
                var replay_window = std.DynamicBitSetUnmanaged.initEmpty(
                    self.allocator,
                    self.replay_window_packets,
                ) catch |err| return mapAllocator(err);
                errdefer replay_window.deinit(self.allocator);
                entry.* = .{ .ssrc = ssrc, .replay_window = replay_window };
                return &entry.*.?;
            }
        }
        return error.InvalidSession;
    }

    fn resolveSequence(state: *SsrcState, sequence: u16) SrtpError!ResolvedSequence {
        const highest = state.highest_index orelse return .{
            .index = sequence,
            .roc = 0,
            .replay = false,
        };
        const roc_base = (highest / sequence_block) * sequence_block;
        const candidate = roc_base + sequence;
        const candidates = [_]u64{
            candidate,
            if (candidate >= sequence_block) candidate - sequence_block else index_modulus,
            candidate + sequence_block,
        };
        var chosen: u64 = candidate;
        var best_distance: u64 = std.math.maxInt(u64);
        for (candidates) |candidate_index| {
            if (candidate_index >= index_modulus) continue;
            const distance = if (candidate_index >= highest)
                candidate_index - highest
            else
                highest - candidate_index;
            if (distance < best_distance) {
                best_distance = distance;
                chosen = candidate_index;
            }
        }
        const replay = if (chosen > highest)
            false
        else blk: {
            const offset: usize = @intCast(highest - chosen);
            break :blk offset >= state.replay_window.capacity() or
                state.replay_window.isSet(offset);
        };
        return .{
            .index = chosen,
            .roc = @intCast(chosen / sequence_block),
            .replay = replay,
        };
    }

    fn recordIndex(state: *SsrcState, index: u64) SrtpError!void {
        const highest = state.highest_index orelse {
            state.highest_index = index;
            state.replay_window.set(0);
            state.roc = @intCast(index / sequence_block);
            return;
        };
        if (index > highest) {
            const delta: usize = @intCast(index - highest);
            if (delta >= state.replay_window.capacity()) {
                state.replay_window.setRangeValue(
                    .{ .start = 0, .end = state.replay_window.capacity() },
                    false,
                );
            } else {
                var offset: usize = state.replay_window.capacity() - 1;
                while (offset >= delta) : (offset -= 1) {
                    state.replay_window.setValue(offset, state.replay_window.isSet(offset - delta));
                }
                var clear: usize = 0;
                while (clear < delta and clear < state.replay_window.capacity()) : (clear += 1) {
                    state.replay_window.setValue(clear, false);
                }
            }
        }
        const offset: usize = if (index > highest)
            0
        else
            @intCast(highest - index);
        state.highest_index = index;
        state.replay_window.set(offset);
        state.roc = @intCast(index / sequence_block);
    }
};

const ProtectedRtpHeader = struct {
    header_length: usize,
    sequence: u16,
    ssrc: u32,
};

/// Parses only the unencrypted RTP header fields needed by SRTP. Padding is
/// intentionally ignored because RFC 3711 encrypts both padding octets and
/// the padding-count byte; the trailing authentication tag is not part of it.
fn parseProtectedRtpHeader(input: []const u8) SrtpError!ProtectedRtpHeader {
    if (input.len < 12) return error.Truncated;
    const first = input[0];
    if ((first >> 6) != 2) return error.UnsupportedVersion;
    const csrc_count: usize = first & 0x0f;
    var cursor: usize = 12 + csrc_count * 4;
    if (input.len < cursor) return error.Truncated;
    if ((first & 0x10) != 0) {
        if (input.len < cursor + 4) return error.Truncated;
        const words = std.mem.readInt(u16, input[cursor + 2 ..][0..2], .big);
        cursor += 4;
        const extension_length = @as(usize, words) * 4;
        if (input.len < cursor + extension_length) return error.Truncated;
        cursor += extension_length;
    }
    return .{
        .header_length = cursor,
        .sequence = std.mem.readInt(u16, input[2..4], .big),
        .ssrc = std.mem.readInt(u32, input[8..12], .big),
    };
}

fn plaintextPayloadLength(first_byte: u8, plaintext: []const u8) SrtpError!usize {
    if ((first_byte & 0x20) == 0) return plaintext.len;
    if (plaintext.len == 0) return error.ProtocolViolation;
    const padding_bytes = plaintext[plaintext.len - 1];
    if (padding_bytes == 0 or @as(usize, padding_bytes) > plaintext.len) {
        return error.ProtocolViolation;
    }
    return plaintext.len - padding_bytes;
}

pub const SrtcpContext = struct {
    allocator: std.mem.Allocator,
    key: KeyMaterial,
    salt: [salt_length]u8,
    next_index: u31 = 0,
    last_received_index: ?u31 = null,
    protected_packets: u64 = 0,
    unprotected_packets: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) SrtpError!SrtcpContext {
        if (config.isZero()) return error.InvalidKeyMaterial;
        return .{
            .allocator = allocator,
            .key = config.key,
            .salt = config.salt,
        };
    }

    pub fn deinit(self: *SrtcpContext) void {
        self.key.secureZero();
        std.crypto.secureZero(u8, &self.salt);
        self.* = undefined;
    }

    /// Transfers the monotonic SRTCP index and counters to a freshly
    /// initialized context carrying replacement key material.
    pub fn adoptState(self: *SrtcpContext, previous: *SrtcpContext) void {
        self.next_index = previous.next_index;
        self.last_received_index = previous.last_received_index;
        self.protected_packets = previous.protected_packets;
        self.unprotected_packets = previous.unprotected_packets;
    }

    /// Encrypts an RTCP compound packet. The returned buffer is:
    /// `RTCP first 8 bytes || ciphertext || tag || E/index`.
    ///
    /// RFC 7714 Section 9.2 places the AEAD authentication tag immediately
    /// before the ESRTCP word, so the ESRTCP word is the final four octets.
    pub fn protectRtcp(
        self: *SrtcpContext,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SrtpError![]u8 {
        if (input.len > maximum_packet) return error.PacketTooLarge;
        if (input.len < 8 or self.next_index == std.math.maxInt(u31)) return error.InvalidSession;
        try validateRtcpCompoundFraming(input);
        const index = self.next_index;
        const trailer = (0x8000_0000 | @as(u32, index));

        const output = try allocator.alloc(u8, input.len + 4 + tag_length);
        errdefer allocator.free(output);
        @memcpy(output[0..8], input[0..8]);
        const plaintext = input[8..];
        const ciphertext = output[8..][0..plaintext.len];
        const tag_offset = 8 + plaintext.len;
        const trailer_offset = output.len - 4;
        std.mem.writeInt(u32, output[trailer_offset..][0..4], trailer, .big);

        const ad = try allocator.alloc(u8, 12);
        defer allocator.free(ad);
        @memcpy(ad[0..8], input[0..8]);
        @memcpy(ad[8..12], output[trailer_offset..][0..4]);

        const ssrc = std.mem.readInt(u32, input[4..8], .big);
        const iv = srtcpIv(self.salt, ssrc, index);
        var tag: [tag_length]u8 = undefined;
        encryptGcm(
            &self.key,
            ciphertext,
            &tag,
            plaintext,
            ad,
            iv,
        );
        @memcpy(output[tag_offset..][0..tag_length], &tag);
        self.next_index += 1;
        self.protected_packets += 1;
        return output;
    }

    /// Authenticates and decrypts an AES-GCM SRTCP packet. The returned buffer
    /// is the original RTCP compound packet with its authentication tag and
    /// E/index trailer removed. RFC 7714 Section 9.2 places the tag immediately
    /// before the final four-octet ESRTCP word.
    pub fn unprotectRtcp(
        self: *SrtcpContext,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SrtpError![]u8 {
        if (input.len > maximum_packet + 20) return error.PacketTooLarge;
        if (input.len < 8 + 4 + tag_length) return error.Truncated;
        const trailer_offset = input.len - 4;
        const trailer = std.mem.readInt(u32, input[trailer_offset..][0..4], .big);
        if ((trailer & 0x8000_0000) == 0) return error.ProtocolViolation;
        const index: u31 = @truncate(trailer);
        if (self.last_received_index) |last_index| {
            if (index <= last_index) return error.ReplayRejected;
        }

        const tag_offset = trailer_offset - tag_length;
        const ad = try allocator.alloc(u8, 12);
        defer allocator.free(ad);
        @memcpy(ad[0..8], input[0..8]);
        @memcpy(ad[8..12], input[trailer_offset..][0..4]);
        const ciphertext = input[8..tag_offset];
        const stored_tag = input[tag_offset..trailer_offset][0..tag_length].*;
        const plaintext_len = ciphertext.len;
        const plaintext = try allocator.alloc(u8, plaintext_len);
        defer allocator.free(plaintext);

        const ssrc = std.mem.readInt(u32, input[4..8], .big);
        const iv = srtcpIv(self.salt, ssrc, index);
        try decryptGcm(
            &self.key,
            plaintext,
            ciphertext,
            stored_tag,
            ad,
            iv,
        );

        const original = try allocator.alloc(u8, 8 + plaintext.len);
        errdefer allocator.free(original);
        @memcpy(original[0..8], input[0..8]);
        @memcpy(original[8..], plaintext);
        self.last_received_index = index;
        self.unprotected_packets += 1;
        return original;
    }
};

/// RFC 7714 Section 8.1: `(00 00 || SSRC || ROC || SEQ) XOR salt`.
fn rtpIv(salt: [salt_length]u8, ssrc: u32, roc: u32, sequence: u16) [12]u8 {
    var iv: [12]u8 = salt;
    var mask: [12]u8 = @splat(0);
    std.mem.writeInt(u32, mask[2..6], ssrc, .big);
    std.mem.writeInt(u32, mask[6..10], roc, .big);
    std.mem.writeInt(u16, mask[10..12], sequence, .big);
    for (&iv, mask) |*byte, value| byte.* ^= value;
    return iv;
}

fn srtcpIv(salt: [salt_length]u8, ssrc: u32, index: u31) [12]u8 {
    var iv: [12]u8 = salt;
    var value: [12]u8 = @splat(0);
    std.mem.writeInt(u32, value[2..6], ssrc, .big);
    std.mem.writeInt(u32, value[8..12], @as(u32, index), .big);
    for (&iv, value) |*byte, mask| byte.* ^= mask;
    return iv;
}

fn encryptGcm(
    key: *const KeyMaterial,
    ciphertext: []u8,
    tag: *[tag_length]u8,
    plaintext: []const u8,
    ad: []const u8,
    iv: [12]u8,
) void {
    switch (key.*) {
        .aes_128_gcm => |actual| std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
            ciphertext,
            tag,
            plaintext,
            ad,
            iv,
            actual,
        ),
        .aes_256_gcm => |actual| std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(
            ciphertext,
            tag,
            plaintext,
            ad,
            iv,
            actual,
        ),
    }
}

fn decryptGcm(
    key: *const KeyMaterial,
    plaintext: []u8,
    ciphertext: []const u8,
    tag: [tag_length]u8,
    ad: []const u8,
    iv: [12]u8,
) SrtpError!void {
    switch (key.*) {
        .aes_128_gcm => |actual| std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(
            plaintext,
            ciphertext,
            tag,
            ad,
            iv,
            actual,
        ) catch |err| return err,
        .aes_256_gcm => |actual| std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(
            plaintext,
            ciphertext,
            tag,
            ad,
            iv,
            actual,
        ) catch |err| return err,
    }
}

fn forwardSequenceDistance(first: u16, later: u16) u16 {
    const distance: u64 = if (later >= first)
        @as(u64, later) - first
    else
        sequence_modulus - first + later;
    return @intCast(distance % sequence_modulus);
}

fn mapAllocator(err: std.mem.Allocator.Error) SrtpError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn validateRtcpCompoundFraming(input: []const u8) SrtpError!void {
    if (input.len < 4 or input.len % 4 != 0) return error.ProtocolViolation;
    var cursor: usize = 0;
    while (cursor < input.len) {
        if (input.len - cursor < 4) return error.Truncated;
        if ((input[cursor] >> 6) != 2) return error.ProtocolViolation;
        const words_minus_one = std.mem.readInt(u16, input[cursor + 2 ..][0..2], .big);
        const packet_length = (@as(usize, words_minus_one) + 1) * 4;
        if (packet_length < 4 or input.len - cursor < packet_length) return error.Truncated;
        cursor += packet_length;
    }
}
