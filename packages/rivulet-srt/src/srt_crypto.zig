const std = @import("std");
const srt = @import("srt.zig");

/// Sans-I/O SRT keying material and AES-CTR payload protection.
///
/// This follows draft-sharabayko-srt encryption: PBKDF2-HMAC-SHA1 with 2048
/// iterations, RFC 3394 AES key wrap, KM messages and the SRT AES-CTR counter
/// layout. AES-192 is rejected because Zig 0.17.1 does not expose an AES-192
/// implementation. AES-GCM KM messages are rejected until retransmission
/// re-authentication is implemented for authenticated SRT payloads.
pub const CryptoError = srt.SrtError || error{
    InvalidKeyMaterial,
    InvalidPassphrase,
    InvalidCounter,
    UnsupportedCipher,
    UnsupportedCryptoMode,
    BadSecret,
    AuthenticationFailed,
    MessageTooLarge,
};

pub const key_material_header_length: usize = 16;
pub const salt_length: usize = 16;
pub const max_key_length: usize = 32;
pub const wrap_integrity_length: usize = 8;
pub const pbkdf2_iterations: u32 = 2_048;
pub const pbkdf2_salt_length: usize = 8;
pub const max_passphrase_length: usize = 128;
pub const km_signature: u16 = 0x2029;
pub const km_version: u8 = 1;
pub const km_packet_type: u8 = 2;
pub const km_stream_encapsulation_srt: u8 = 2;
pub const km_max_length: usize =
    key_material_header_length +
    salt_length +
    (max_key_length * 2) +
    wrap_integrity_length;

pub const Cipher = enum(u16) {
    none = 0,
    aes_128 = 2,
    aes_192 = 3,
    aes_256 = 4,
    _,

    pub fn fromRaw(raw: u16) CryptoError!Cipher {
        return std.enums.fromInt(Cipher, raw) orelse error.ProtocolViolation;
    }

    pub fn keyLength(self: Cipher) CryptoError!usize {
        return switch (self) {
            .aes_128 => 16,
            .aes_256 => 32,
            .aes_192 => error.UnsupportedCipher,
            .none, _ => error.UnsupportedCipher,
        };
    }
};

pub const CryptoMode = enum(u8) {
    none = 0,
    aes_ecb = 1,
    aes_ctr = 2,
    aes_cbc = 3,
    aes_gcm = 4,
    _,

    pub fn fromRaw(raw: u8) CryptoError!CryptoMode {
        return std.enums.fromInt(CryptoMode, raw) orelse error.ProtocolViolation;
    }
};

pub const AuthMode = enum(u8) {
    none = 0,
    aes_gcm = 1,
    _,

    pub fn fromRaw(raw: u8) CryptoError!AuthMode {
        return std.enums.fromInt(AuthMode, raw) orelse error.ProtocolViolation;
    }
};

pub const KmState = enum(u32) {
    unsecured = 0,
    securing = 1,
    secured = 2,
    no_secret = 3,
    bad_secret = 4,
    bad_crypto_mode = 5,
    _,
};

pub const KeySelection = enum(u2) {
    none = 0,
    even = 1,
    odd = 2,
};

pub const KeyMaterial = struct {
    cipher: Cipher,
    mode: CryptoMode = .aes_ctr,
    salt: [salt_length]u8 = @splat(0),
    even_key: [max_key_length]u8 = @splat(0),
    odd_key: [max_key_length]u8 = @splat(0),
    has_even: bool = false,
    has_odd: bool = false,

    pub fn generate(
        cipher: Cipher,
        random: std.Random,
    ) CryptoError!KeyMaterial {
        const key_length = try cipher.keyLength();
        var material: KeyMaterial = .{ .cipher = cipher };
        random.bytes(&material.salt);
        random.bytes(material.even_key[0..key_length]);
        material.has_even = true;
        return material;
    }

    pub fn initEven(
        cipher: Cipher,
        salt: [salt_length]u8,
        key: []const u8,
    ) CryptoError!KeyMaterial {
        const key_length = try cipher.keyLength();
        if (key.len != key_length) return error.InvalidKeyMaterial;
        var material: KeyMaterial = .{
            .cipher = cipher,
            .salt = salt,
        };
        @memcpy(material.even_key[0..key_length], key);
        material.has_even = true;
        return material;
    }

    pub fn initBoth(
        cipher: Cipher,
        salt: [salt_length]u8,
        even_key: []const u8,
        odd_key: []const u8,
    ) CryptoError!KeyMaterial {
        const key_length = try cipher.keyLength();
        if (even_key.len != key_length or odd_key.len != key_length) {
            return error.InvalidKeyMaterial;
        }
        var material: KeyMaterial = .{
            .cipher = cipher,
            .salt = salt,
        };
        @memcpy(material.even_key[0..key_length], even_key);
        @memcpy(material.odd_key[0..key_length], odd_key);
        material.has_even = true;
        material.has_odd = true;
        return material;
    }

    pub fn deinit(self: *KeyMaterial) void {
        std.crypto.secureZero(u8, &self.salt);
        std.crypto.secureZero(u8, &self.even_key);
        std.crypto.secureZero(u8, &self.odd_key);
        self.has_even = false;
        self.has_odd = false;
        self.* = undefined;
    }

    pub fn primaryKey(self: *const KeyMaterial) CryptoError!TrafficKey {
        if (self.mode != .aes_ctr) return error.UnsupportedCryptoMode;
        const key_length = try self.cipher.keyLength();
        if (self.has_even) {
            return TrafficKey.init(
                self.cipher,
                self.salt,
                self.even_key[0..key_length],
            );
        }
        if (self.has_odd) {
            var traffic_key = try TrafficKey.init(
                self.cipher,
                self.salt,
                self.odd_key[0..key_length],
            );
            traffic_key.selector = .odd;
            return traffic_key;
        }
        return error.InvalidKeyMaterial;
    }

    pub fn keyLength(self: *const KeyMaterial) CryptoError!usize {
        return self.cipher.keyLength();
    }

    pub fn eql(self: *const KeyMaterial, other: *const KeyMaterial) bool {
        if (self.cipher != other.cipher or
            self.mode != other.mode or
            self.has_even != other.has_even or
            self.has_odd != other.has_odd)
        {
            return false;
        }
        if (!std.mem.eql(u8, &self.salt, &other.salt)) return false;
        if (self.has_even and
            !std.mem.eql(u8, &self.even_key, &other.even_key))
        {
            return false;
        }
        if (self.has_odd and
            !std.mem.eql(u8, &self.odd_key, &other.odd_key))
        {
            return false;
        }
        return true;
    }
};

pub const TrafficKey = struct {
    cipher: Cipher,
    mode: CryptoMode = .aes_ctr,
    salt: [salt_length]u8,
    key: [max_key_length]u8 = @splat(0),
    key_length: u8,
    selector: KeySelection = .even,

    pub fn init(
        cipher: Cipher,
        salt: [salt_length]u8,
        key: []const u8,
    ) CryptoError!TrafficKey {
        if (cipher != .aes_128 and cipher != .aes_256) {
            return error.UnsupportedCipher;
        }
        const expected_length = try cipher.keyLength();
        if (key.len != expected_length) return error.InvalidKeyMaterial;
        var traffic_key: TrafficKey = .{
            .cipher = cipher,
            .salt = salt,
            .key_length = @intCast(expected_length),
        };
        @memcpy(traffic_key.key[0..expected_length], key);
        return traffic_key;
    }

    pub fn deinit(self: *TrafficKey) void {
        std.crypto.secureZero(u8, &self.salt);
        std.crypto.secureZero(u8, &self.key);
        self.* = undefined;
    }
};

pub const ParsedKeyMaterial = struct {
    material: KeyMaterial,
    key_index: u32,
    auth_mode: AuthMode,
    stream_encapsulation: u8,

    pub fn deinit(self: *ParsedKeyMaterial) void {
        self.material.deinit();
        self.* = undefined;
    }
};

pub fn deriveKek(
    passphrase: []const u8,
    salt: [salt_length]u8,
    key_length: usize,
) CryptoError![max_key_length]u8 {
    if (passphrase.len == 0 or passphrase.len > max_passphrase_length) {
        return error.InvalidPassphrase;
    }
    if (key_length != 16 and key_length != 32) return error.UnsupportedCipher;
    var kek: [max_key_length]u8 = @splat(0);
    std.crypto.pwhash.pbkdf2(
        kek[0..key_length],
        passphrase,
        salt[salt_length - pbkdf2_salt_length ..],
        pbkdf2_iterations,
        std.crypto.auth.hmac.HmacSha1,
    ) catch return error.InvalidKeyMaterial;
    return kek;
}

pub fn encodeKeyMaterial(
    allocator: std.mem.Allocator,
    material: *const KeyMaterial,
    passphrase: []const u8,
) (CryptoError || std.mem.Allocator.Error)![]u8 {
    if (material.cipher != .aes_128 and material.cipher != .aes_256) {
        return error.UnsupportedCipher;
    }
    if (material.mode != .aes_ctr) return error.UnsupportedCryptoMode;
    if (!material.has_even and !material.has_odd) {
        return error.InvalidKeyMaterial;
    }
    const key_length = try material.cipher.keyLength();
    const key_count: usize =
        @as(usize, @intFromBool(material.has_even)) +
        @as(usize, @intFromBool(material.has_odd));
    const wrapped_length = key_count * key_length + wrap_integrity_length;
    const total_length =
        key_material_header_length + salt_length + wrapped_length;

    var key_blob: [max_key_length * 2]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_blob);
    var cursor: usize = 0;
    if (material.has_even) {
        @memcpy(key_blob[cursor..][0..key_length], material.even_key[0..key_length]);
        cursor += key_length;
    }
    if (material.has_odd) {
        @memcpy(key_blob[cursor..][0..key_length], material.odd_key[0..key_length]);
        cursor += key_length;
    }

    var kek = try deriveKek(passphrase, material.salt, key_length);
    defer std.crypto.secureZero(u8, &kek);
    var wrapped: [max_key_length * 2 + wrap_integrity_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &wrapped);
    try aesWrap(
        material.cipher,
        kek[0..key_length],
        key_blob[0..cursor],
        wrapped[0..wrapped_length],
    );

    const output = try allocator.alloc(u8, total_length);
    errdefer allocator.free(output);
    const key_flags: u8 = @as(u8, @intFromBool(material.has_even)) |
        (@as(u8, @intFromBool(material.has_odd)) << 1);
    output[0] = (km_version << 4) | km_packet_type;
    std.mem.writeInt(u16, output[1..3], km_signature, .big);
    output[3] = key_flags;
    std.mem.writeInt(u32, output[4..8], 0, .big);
    output[8] = @backingInt(CryptoMode.aes_ctr);
    output[9] = @backingInt(AuthMode.none);
    output[10] = km_stream_encapsulation_srt;
    output[11] = 0;
    std.mem.writeInt(u16, output[12..14], 0, .big);
    output[14] = @intCast(salt_length / 4);
    output[15] = @intCast(key_length / 4);
    @memcpy(output[16..32], &material.salt);
    @memcpy(output[32..], wrapped[0..wrapped_length]);
    return output;
}

pub fn decodeKeyMaterial(
    allocator: std.mem.Allocator,
    message: []const u8,
    passphrase: []const u8,
) (CryptoError || std.mem.Allocator.Error)!ParsedKeyMaterial {
    _ = allocator;
    if (message.len < key_material_header_length + salt_length +
        wrap_integrity_length + 16)
    {
        return error.Truncated;
    }
    if (message.len > km_max_length) return error.MessageTooLarge;
    if (message[0] != (km_version << 4) | km_packet_type) {
        return error.ProtocolViolation;
    }
    if (std.mem.readInt(u16, message[1..3], .big) != km_signature) {
        return error.ProtocolViolation;
    }
    if ((message[3] & 0xfc) != 0) return error.ProtocolViolation;
    const key_flags = message[3] & 0x03;
    if (key_flags == 0) return error.InvalidKeyMaterial;
    const key_index = std.mem.readInt(u32, message[4..8], .big);
    if (key_index != 0) return error.UnsupportedCryptoMode;
    const mode = try CryptoMode.fromRaw(message[8]);
    const auth = try AuthMode.fromRaw(message[9]);
    const stream_encapsulation = message[10];
    if (message[11] != 0) return error.ProtocolViolation;
    if (std.mem.readInt(u16, message[12..14], .big) != 0) {
        return error.ProtocolViolation;
    }
    if (message[14] != salt_length / 4) return error.InvalidKeyMaterial;
    const key_length_encoded = message[15];
    if (key_length_encoded != 4 and key_length_encoded != 8) {
        return error.UnsupportedCipher;
    }
    if (mode != .aes_ctr or auth != .none) {
        return error.UnsupportedCryptoMode;
    }
    if (stream_encapsulation != km_stream_encapsulation_srt) {
        return error.ProtocolViolation;
    }
    const key_length: usize = @as(usize, key_length_encoded) * 4;
    const key_count: usize =
        @as(usize, @intFromBool((key_flags & 0x01) != 0)) +
        @as(usize, @intFromBool((key_flags & 0x02) != 0));
    const wrapped_length = key_count * key_length + wrap_integrity_length;
    if (message.len != key_material_header_length + salt_length + wrapped_length) {
        return error.ProtocolViolation;
    }
    const cipher: Cipher = if (key_length == 16) .aes_128 else .aes_256;
    var salt: [salt_length]u8 = undefined;
    @memcpy(&salt, message[16..32]);

    var kek = try deriveKek(passphrase, salt, key_length);
    defer std.crypto.secureZero(u8, &kek);
    var key_blob: [max_key_length * 2]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_blob);
    const unwrapped_length = key_count * key_length;
    aesUnwrap(
        cipher,
        kek[0..key_length],
        message[32..],
        key_blob[0..unwrapped_length],
    ) catch |err| switch (err) {
        error.AuthenticationFailed => return error.BadSecret,
        else => return err,
    };

    var material: KeyMaterial = .{
        .cipher = cipher,
        .mode = .aes_ctr,
        .salt = salt,
    };
    var cursor: usize = 0;
    if ((key_flags & 0x01) != 0) {
        @memcpy(material.even_key[0..key_length], key_blob[cursor..][0..key_length]);
        material.has_even = true;
        cursor += key_length;
    }
    if ((key_flags & 0x02) != 0) {
        @memcpy(material.odd_key[0..key_length], key_blob[cursor..][0..key_length]);
        material.has_odd = true;
    }
    return .{
        .material = material,
        .key_index = key_index,
        .auth_mode = auth,
        .stream_encapsulation = stream_encapsulation,
    };
}

pub fn encodeKeyMaterialError(
    allocator: std.mem.Allocator,
    state: KmState,
) std.mem.Allocator.Error![]u8 {
    const output = try allocator.alloc(u8, 4);
    std.mem.writeInt(u32, output[0..4], @backingInt(state), .big);
    return output;
}

pub fn decodeKeyMaterialError(message: []const u8) CryptoError!KmState {
    if (message.len != 4) return error.ProtocolViolation;
    return std.enums.fromInt(
        KmState,
        std.mem.readInt(u32, message[0..4], .big),
    ) orelse error.ProtocolViolation;
}

pub fn counterBlock(
    salt: [salt_length]u8,
    sequence: u32,
) CryptoError![16]u8 {
    if (sequence >= srt.sequence_modulus) return error.InvalidCounter;
    var block: [16]u8 = @splat(0);
    std.mem.writeInt(u32, block[10..14], sequence, .big);
    for (0..14) |index| block[index] ^= salt[index];
    return block;
}

pub fn encryptPayload(
    key: *const TrafficKey,
    sequence: u32,
    plaintext: []const u8,
    ciphertext: []u8,
) CryptoError!void {
    if (key.mode != .aes_ctr) return error.UnsupportedCryptoMode;
    if (plaintext.len > srt.max_payload or ciphertext.len != plaintext.len) {
        return error.InvalidArgument;
    }
    const counter = try counterBlock(key.salt, sequence);
    switch (key.cipher) {
        .aes_128 => aesCtrXor(
            std.crypto.core.aes.Aes128,
            key.key[0..16],
            counter,
            plaintext,
            ciphertext,
        ),
        .aes_256 => aesCtrXor(
            std.crypto.core.aes.Aes256,
            key.key[0..32],
            counter,
            plaintext,
            ciphertext,
        ),
        else => return error.UnsupportedCipher,
    }
}

pub fn decryptPayload(
    key: *const TrafficKey,
    sequence: u32,
    ciphertext: []const u8,
    plaintext: []u8,
) CryptoError!void {
    return encryptPayload(key, sequence, ciphertext, plaintext);
}

fn aesCtrXor(
    comptime Aes: type,
    key: []const u8,
    initial_counter: [16]u8,
    input: []const u8,
    output: []u8,
) void {
    const key_array: [Aes.key_bits / 8]u8 = key[0 .. Aes.key_bits / 8].*;
    const ctx = Aes.initEnc(key_array);
    var counter = initial_counter;
    var keystream: [16]u8 = undefined;
    var offset: usize = 0;
    while (offset < input.len) : (offset += 16) {
        ctx.encrypt(&keystream, &counter);
        const count = @min(16, input.len - offset);
        for (0..count) |index| {
            output[offset + index] = input[offset + index] ^ keystream[index];
        }
        incrementBlockCounter(&counter);
    }
}

fn incrementBlockCounter(counter: *[16]u8) void {
    counter[15] +%= 1;
    if (counter[15] == 0) counter[14] +%= 1;
}

fn aesWrap(
    cipher: Cipher,
    kek: []const u8,
    plaintext: []const u8,
    output: []u8,
) CryptoError!void {
    if (plaintext.len < 16 or plaintext.len % 8 != 0 or
        output.len != plaintext.len + wrap_integrity_length)
    {
        return error.InvalidKeyMaterial;
    }
    const block_count = plaintext.len / 8;
    var a: [8]u8 = @splat(0xa6);
    var r: [max_key_length * 2]u8 = undefined;
    @memcpy(r[0..plaintext.len], plaintext);
    var round: u64 = 0;
    while (round < 6) : (round += 1) {
        var index: usize = 0;
        while (index < block_count) : (index += 1) {
            var input_block: [16]u8 = undefined;
            var output_block: [16]u8 = undefined;
            @memcpy(input_block[0..8], &a);
            @memcpy(input_block[8..16], r[index * 8 ..][0..8]);
            switch (cipher) {
                .aes_128 => {
                    const ctx = std.crypto.core.aes.Aes128.initEnc(kek[0..16].*);
                    ctx.encrypt(&output_block, &input_block);
                },
                .aes_256 => {
                    const ctx = std.crypto.core.aes.Aes256.initEnc(kek[0..32].*);
                    ctx.encrypt(&output_block, &input_block);
                },
                else => return error.UnsupportedCipher,
            }
            var t_bytes: [8]u8 = undefined;
            const t = round * @as(u64, block_count) + index + 1;
            std.mem.writeInt(u64, &t_bytes, t, .big);
            for (0..8) |byte_index| {
                a[byte_index] = output_block[byte_index] ^ t_bytes[byte_index];
            }
            @memcpy(r[index * 8 ..][0..8], output_block[8..16]);
        }
    }
    @memcpy(output[0..8], &a);
    @memcpy(output[8..], r[0..plaintext.len]);
}

fn aesUnwrap(
    cipher: Cipher,
    kek: []const u8,
    ciphertext: []const u8,
    output: []u8,
) CryptoError!void {
    if (ciphertext.len < 24 or ciphertext.len % 8 != 0 or
        output.len + wrap_integrity_length != ciphertext.len)
    {
        return error.InvalidKeyMaterial;
    }
    const block_count = output.len / 8;
    var a: [8]u8 = undefined;
    @memcpy(&a, ciphertext[0..8]);
    var r: [max_key_length * 2]u8 = undefined;
    @memcpy(r[0..output.len], ciphertext[8..]);
    var round: i64 = 5;
    while (round >= 0) : (round -= 1) {
        var index: i64 = @intCast(block_count);
        while (index > 0) : (index -= 1) {
            const byte_index: usize = @intCast(index - 1);
            const t: u64 = @as(u64, @intCast(round)) *
                @as(u64, block_count) +
                @as(u64, @intCast(index));
            var t_bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &t_bytes, t, .big);
            var input_block: [16]u8 = undefined;
            var output_block: [16]u8 = undefined;
            for (0..8) |i| input_block[i] = a[i] ^ t_bytes[i];
            @memcpy(input_block[8..16], r[byte_index * 8 ..][0..8]);
            switch (cipher) {
                .aes_128 => {
                    const ctx = std.crypto.core.aes.Aes128.initDec(kek[0..16].*);
                    ctx.decrypt(&output_block, &input_block);
                },
                .aes_256 => {
                    const ctx = std.crypto.core.aes.Aes256.initDec(kek[0..32].*);
                    ctx.decrypt(&output_block, &input_block);
                },
                else => return error.UnsupportedCipher,
            }
            @memcpy(&a, output_block[0..8]);
            @memcpy(r[byte_index * 8 ..][0..8], output_block[8..16]);
        }
    }
    const expected: [8]u8 = @splat(0xa6);
    if (!std.crypto.timing_safe.eql([8]u8, a, expected)) {
        std.crypto.secureZero(u8, &a);
        std.crypto.secureZero(u8, &r);
        return error.AuthenticationFailed;
    }
    @memcpy(output, r[0..output.len]);
    std.crypto.secureZero(u8, &a);
    std.crypto.secureZero(u8, &r);
}

test "SRT KM message wraps and unwraps AES-128 and AES-256 keys" {
    const allocator = std.testing.allocator;
    const salt: [salt_length]u8 = .{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const kek = try deriveKek(
        "correct horse battery staple",
        salt,
        16,
    );
    const expected_kek = [_]u8{
        0x12, 0xaa, 0xa5, 0x7c, 0xd2, 0x8a, 0x51, 0xa5,
        0xb5, 0xc7, 0xd6, 0x43, 0xe4, 0x88, 0xb6, 0x4e,
    };
    try std.testing.expectEqualSlices(
        u8,
        &expected_kek,
        kek[0..expected_kek.len],
    );
    const key_128: [16]u8 = .{
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const key_256: [32]u8 = .{
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    };

    var material_128 = try KeyMaterial.initEven(
        .aes_128,
        salt,
        &key_128,
    );
    defer material_128.deinit();
    const encoded_128 = try encodeKeyMaterial(
        allocator,
        &material_128,
        "correct horse battery staple",
    );
    defer allocator.free(encoded_128);
    try std.testing.expectEqual(@as(usize, 56), encoded_128.len);
    var parsed_128 = try decodeKeyMaterial(
        allocator,
        encoded_128,
        "correct horse battery staple",
    );
    defer parsed_128.deinit();
    try std.testing.expect(parsed_128.material.eql(&material_128));
    try std.testing.expectError(
        error.BadSecret,
        decodeKeyMaterial(allocator, encoded_128, "wrong secret"),
    );

    var material_256 = try KeyMaterial.initBoth(
        .aes_256,
        salt,
        &key_256,
        &key_256,
    );
    defer material_256.deinit();
    const encoded_256 = try encodeKeyMaterial(
        allocator,
        &material_256,
        "correct horse battery staple",
    );
    defer allocator.free(encoded_256);
    try std.testing.expectEqual(@as(usize, 104), encoded_256.len);
    var parsed_256 = try decodeKeyMaterial(
        allocator,
        encoded_256,
        "correct horse battery staple",
    );
    defer parsed_256.deinit();
    try std.testing.expect(parsed_256.material.eql(&material_256));
}

test "SRT AES-CTR uses the draft counter layout and round trips" {
    const salt: [salt_length]u8 = .{
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    };
    const key_bytes: [16]u8 = .{
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    };
    const traffic_key = try TrafficKey.init(.aes_128, salt, &key_bytes);
    const counter = try counterBlock(salt, 0x0102_0304);
    const expected_counter = [_]u8{
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xbb, 0xc9, 0xdf, 0xe9, 0x00, 0x00,
    };
    try std.testing.expectEqualSlices(u8, &expected_counter, &counter);

    const plaintext = "SRT payload protected with AES-CTR";
    var ciphertext: [plaintext.len]u8 = undefined;
    try encryptPayload(&traffic_key, 0x0102_0304, plaintext, &ciphertext);
    const expected_ciphertext = [_]u8{
        0xfd, 0xc4, 0x82, 0xf4, 0x78, 0x7f, 0xd6, 0xcf,
        0xf0, 0x10, 0xfd, 0x4e, 0xec, 0x0e, 0x71, 0x9c,
        0x9e, 0x1e, 0x19, 0x74, 0xd4, 0x54, 0xd1, 0xde,
        0x90, 0x29, 0x21, 0xb9, 0xac, 0x74, 0xf8, 0x31,
        0x9b, 0xca,
    };
    try std.testing.expectEqualSlices(
        u8,
        &expected_ciphertext,
        &ciphertext,
    );
    try std.testing.expect(!std.mem.eql(u8, plaintext, &ciphertext));
    var decrypted: [plaintext.len]u8 = undefined;
    try decryptPayload(
        &traffic_key,
        0x0102_0304,
        &ciphertext,
        &decrypted,
    );
    try std.testing.expectEqualStrings(plaintext, &decrypted);

    var other_ciphertext: [plaintext.len]u8 = undefined;
    try encryptPayload(
        &traffic_key,
        0x0102_0305,
        plaintext,
        &other_ciphertext,
    );
    try std.testing.expect(!std.mem.eql(u8, &ciphertext, &other_ciphertext));
}

test "SRT key wrap matches RFC 3394 and rejects tampering" {
    const kek = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const key = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    const expected_wrapped = [_]u8{
        0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
        0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
        0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
    };
    var wrapped: [expected_wrapped.len]u8 = undefined;
    try aesWrap(.aes_128, &kek, &key, &wrapped);
    try std.testing.expectEqualSlices(u8, &expected_wrapped, &wrapped);

    wrapped[0] ^= 0x01;
    var unwrapped: [key.len]u8 = undefined;
    try std.testing.expectError(
        error.AuthenticationFailed,
        aesUnwrap(.aes_128, &kek, &wrapped, &unwrapped),
    );
}

test "SRT KM parser rejects unsupported cipher modes and malformed input" {
    const allocator = std.testing.allocator;
    const salt: [salt_length]u8 = @splat(0x5a);
    const key: [16]u8 = @splat(0x33);
    var material = try KeyMaterial.initEven(.aes_128, salt, &key);
    defer material.deinit();
    const encoded = try encodeKeyMaterial(
        allocator,
        &material,
        "secret",
    );
    defer allocator.free(encoded);

    var malformed = try allocator.dupe(u8, encoded);
    defer allocator.free(malformed);
    malformed[8] = @backingInt(CryptoMode.aes_gcm);
    malformed[9] = @backingInt(AuthMode.aes_gcm);
    try std.testing.expectError(
        error.UnsupportedCryptoMode,
        decodeKeyMaterial(allocator, malformed, "secret"),
    );

    try std.testing.expectError(
        error.Truncated,
        decodeKeyMaterial(allocator, encoded[0 .. encoded.len - 1], "secret"),
    );
    malformed[8] = @backingInt(CryptoMode.aes_ctr);
    malformed[9] = @backingInt(AuthMode.none);
    malformed[32] ^= 0x80;
    try std.testing.expectError(
        error.BadSecret,
        decodeKeyMaterial(allocator, malformed, "secret"),
    );
    const encoded_state = try encodeKeyMaterialError(
        allocator,
        .bad_secret,
    );
    defer allocator.free(encoded_state);
    try std.testing.expectEqual(
        KmState.bad_secret,
        try decodeKeyMaterialError(encoded_state),
    );
}
