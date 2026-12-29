const std = @import("std");

/// Shared constrained-SDP error set. Development packages may add errors in
/// 0.x releases, but existing names and meanings remain stable within a minor.
pub const SdpError = error{
    ProtocolViolation,
    UnsupportedProtocol,
    UnsupportedAddressFamily,
    UnsupportedFingerprint,
    UnsupportedCodec,
    InvalidTrickleFragment,
    IceRestartUnsupported,
    TooManyTracks,
    TooManyMedia,
    DuplicateMid,
    InvalidIceCredential,
    InvalidFingerprint,
    InvalidMid,
    InvalidRtpMap,
    InvalidCandidate,
    InvalidExtension,
} || std.mem.Allocator.Error;

pub const Error = SdpError;

pub const max_tracks = 16;
pub const max_media = 32;
pub const max_header_extensions = 16;
pub const max_rtp_codecs = 64;
pub const max_ice_ufrag = 64;
pub const max_ice_password = 128;
pub const max_trickle_fragment_bytes = 16 * 1024;
pub const sha256_fingerprint_length = 32;
pub const fingerprint_text_length = sha256_fingerprint_length * 3 - 1;

pub const MediaKind = enum(u8) {
    audio,
    video,
    application,

    pub fn parse(text: []const u8) ?MediaKind {
        return std.meta.stringToEnum(MediaKind, text);
    }

    pub fn label(self: MediaKind) []const u8 {
        return @tagName(self);
    }
};

pub const Direction = enum(u8) {
    sendrecv,
    sendonly,
    recvonly,
    inactive,

    pub fn parse(text: []const u8) ?Direction {
        return std.meta.stringToEnum(Direction, text);
    }

    pub fn label(self: Direction) []const u8 {
        return @tagName(self);
    }
};

pub const SetupRole = enum(u8) {
    actpass,
    active,
    passive,

    pub fn parse(text: []const u8) ?SetupRole {
        return std.meta.stringToEnum(SetupRole, text);
    }

    pub fn label(self: SetupRole) []const u8 {
        return @tagName(self);
    }
};

pub const AddressFamily = enum(u8) {
    ipv4 = 1,
    ipv6 = 2,
};

pub const Address = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,

    pub fn family(self: Address) AddressFamily {
        return switch (self) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
    }

    pub fn byteLength(self: Address) usize {
        return switch (self) {
            .ipv4 => 4,
            .ipv6 => 16,
        };
    }

    pub fn eql(self: Address, other: Address) bool {
        return switch (self) {
            .ipv4 => |left| switch (other) {
                .ipv4 => |right| std.mem.eql(u8, &left, &right),
                .ipv6 => false,
            },
            .ipv6 => |left| switch (other) {
                .ipv4 => false,
                .ipv6 => |right| std.mem.eql(u8, &left, &right),
            },
        };
    }
};

/// Transport-neutral endpoint used by SDP candidates. It owns no socket
/// behavior and deliberately avoids depending on the STUN wire package.
pub const Endpoint = struct {
    address: Address,
    port: u16,

    pub fn eql(self: Endpoint, other: Endpoint) bool {
        return self.port == other.port and self.address.eql(other.address);
    }
};

pub const Fingerprint = struct {
    bytes: [sha256_fingerprint_length]u8,

    pub fn eql(self: Fingerprint, other: Fingerprint) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }

    pub fn format(self: Fingerprint, allocator: std.mem.Allocator) SdpError![]u8 {
        const output = try allocator.alloc(u8, fingerprint_text_length);
        errdefer allocator.free(output);
        const digits = "0123456789ABCDEF";
        var cursor: usize = 0;
        for (self.bytes, 0..) |byte, index| {
            if (index != 0) {
                output[cursor] = ':';
                cursor += 1;
            }
            output[cursor] = digits[byte >> 4];
            output[cursor + 1] = digits[byte & 0x0f];
            cursor += 2;
        }
        return output;
    }
};

pub const RtpMap = struct {
    payload_type: u8,
    codec: []const u8,
    clock_rate: u32,
    encoding_parameters: ?[]const u8 = null,
    channels: ?u16 = null,
};

pub const RtpHeaderExtension = struct {
    id: u8,
    uri: []const u8,
    direction: ?Direction = null,
};

pub const CandidateType = enum(u8) {
    host,
    server_reflexive,
    peer_reflexive,
    relayed,

    pub fn parse(text: []const u8) ?CandidateType {
        if (std.mem.eql(u8, text, "host")) return .host;
        if (std.mem.eql(u8, text, "srflx")) return .server_reflexive;
        if (std.mem.eql(u8, text, "prflx")) return .peer_reflexive;
        if (std.mem.eql(u8, text, "relay")) return .relayed;
        return null;
    }

    pub fn label(self: CandidateType) []const u8 {
        return switch (self) {
            .host => "host",
            .server_reflexive => "srflx",
            .peer_reflexive => "prflx",
            .relayed => "relay",
        };
    }
};

pub const Candidate = struct {
    foundation: []const u8,
    priority: u32,
    endpoint: Endpoint,
    type: CandidateType,
};

pub const Track = struct {
    mid: []const u8,
    kind: MediaKind,
    direction: Direction,
    payload_type: u8,
    codec: []const u8,
    clock_rate: u32,
    channels: ?u16,
    fmtp: ?[]const u8 = null,
    extensions: []RtpHeaderExtension,
};

pub const DataChannelSection = struct {
    mid: []const u8,
    sctp_port: u16,
    max_message_size: ?u32 = null,
};

/// A media section retained in its original offer order after an unsupported
/// codec or media kind has been rejected with port 0.
pub const RejectedMedia = struct {
    mid: []const u8,
    kind: MediaKind,
    first_format: []const u8,
};

/// Identifies the original order of accepted and rejected m= sections.
pub const SectionRef = union(enum) {
    track: usize,
    rejected: usize,
    data_channel,
};

pub const ParsedSdp = struct {
    ice_ufrag: []const u8,
    ice_password: []const u8,
    setup: SetupRole,
    fingerprint: Fingerprint,
    tracks: []Track,
    data_channel: ?DataChannelSection = null,
    rejected_media: []RejectedMedia = &.{},
    sections: []SectionRef = &.{},
    trickle_ice: bool = false,

    pub fn deinit(self: *ParsedSdp, allocator: std.mem.Allocator) void {
        for (self.tracks) |track| allocator.free(track.extensions);
        allocator.free(self.tracks);
        if (self.rejected_media.len != 0) allocator.free(self.rejected_media);
        if (self.sections.len != 0) allocator.free(self.sections);
        self.* = undefined;
    }
};

pub const SessionRole = enum(u8) {
    publish,
    play,

    pub fn label(self: SessionRole) []const u8 {
        return @tagName(self);
    }
};

pub const AnswerOptions = struct {
    local_ice_ufrag: []const u8,
    local_ice_password: []const u8,
    local_fingerprint: Fingerprint,
    local_setup: SetupRole = .passive,
    session_id: []const u8,
    session_name: []const u8 = "Rivulet WebRTC",
    candidates: []const Candidate = &.{},
    role: SessionRole,
    sctp_port: u16 = 5000,
    max_message_size: ?u32 = null,
};

pub const CodecPreference = struct {
    payload_type: ?u8 = null,
    codec: ?[]const u8 = null,
    kind: ?MediaKind = null,
};

pub const OfferOptions = struct {
    codec_preference: CodecPreference = .{},
    allow_partial_media: bool = false,
    maximum_media_tracks: usize = max_tracks,
};

pub fn parseRtpMap(value: []const u8) SdpError!RtpMap {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidRtpMap;
    const payload_text = value[0..space];
    if (!isZeroBasedInteger(payload_text)) return error.InvalidRtpMap;
    const payload_type = std.fmt.parseInt(u8, payload_text, 10) catch
        return error.InvalidRtpMap;
    if (payload_type > 127) return error.InvalidRtpMap;
    const mapping = value[space + 1 ..];
    if (mapping.len == 0) return error.InvalidRtpMap;
    const slash = std.mem.indexOfScalar(u8, mapping, '/') orelse
        return error.InvalidRtpMap;
    const codec = mapping[0..slash];
    if (!isToken(codec)) return error.InvalidRtpMap;
    const remainder = mapping[slash + 1 ..];
    if (remainder.len == 0) return error.InvalidRtpMap;
    const second_slash = std.mem.indexOfScalar(u8, remainder, '/');
    const clock_text = if (second_slash) |index|
        remainder[0..index]
    else
        remainder;
    if (!isPositiveInteger(clock_text)) return error.InvalidRtpMap;
    const clock_rate = std.fmt.parseInt(u32, clock_text, 10) catch
        return error.InvalidRtpMap;

    var encoding_parameters: ?[]const u8 = null;
    var channels: ?u16 = null;
    if (second_slash) |index| {
        const parameters = remainder[index + 1 ..];
        if (!isPositiveInteger(parameters)) return error.InvalidRtpMap;
        encoding_parameters = parameters;
        channels = std.fmt.parseInt(u16, parameters, 10) catch
            return error.InvalidRtpMap;
    }
    return .{
        .payload_type = payload_type,
        .codec = codec,
        .clock_rate = clock_rate,
        .encoding_parameters = encoding_parameters,
        .channels = channels,
    };
}

pub fn attributeValue(value: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, value, prefix)) value[prefix.len..] else null;
}

fn isZeroBasedInteger(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text.len == 1 and text[0] == '0') return true;
    return isPositiveInteger(text);
}

fn isPositiveInteger(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text[0] < '1' or text[0] > '9') return false;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isTokenChar(byte)) return false;
    }
    return true;
}

fn isTokenChar(byte: u8) bool {
    if ((byte >= 'a' and byte <= 'z') or
        (byte >= 'A' and byte <= 'Z') or
        (byte >= '0' and byte <= '9'))
    {
        return true;
    }
    return std.mem.indexOfScalar(
        u8,
        "!#$%&'*+-.^_`{|}~",
        byte,
    ) != null;
}
