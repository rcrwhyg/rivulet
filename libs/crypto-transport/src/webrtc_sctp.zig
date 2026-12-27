const std = @import("std");
const core = @import("rivulet-core");

/// Bounded, sans-I/O SCTP packet, chunk and association-handshake primitives
/// for WebRTC data channels. Socket I/O, timers, retransmission scheduling,
/// DATA/SACK delivery state and DCEP signaling remain adapter or
/// later-milestone concerns.
pub const SctpError = core.Error || error{
    ProtocolViolation,
    Truncated,
    PacketTooLarge,
    InvalidChecksum,
    InvalidChunk,
    TooManyChunks,
    InvalidSack,
    InvalidParameter,
    TooManyParameters,
    InvalidVerificationTag,
    UnexpectedChunk,
    InvalidStateCookie,
    MissingStateCookie,
    InvalidReconfig,
    UnsupportedReconfigParameter,
};

pub const common_header_length: usize = 12;
pub const chunk_header_length: usize = 4;
pub const data_chunk_fixed_length: usize = 16;
pub const sack_chunk_fixed_length: usize = 16;
pub const init_chunk_fixed_length: usize = 20;
/// Keeps one SCTP packet within the worst-case AES-GCM DTLS
/// application-data plaintext cap (16 KiB record fragment minus explicit
/// nonce and authentication tag).
pub const max_packet_bytes: usize = 16_360;
pub const max_chunks: usize = 64;
pub const max_parameters: usize = 32;
pub const max_cookie_length: usize = 128;
pub const default_webrtc_sctp_port: u16 = 5000;

pub const chunk_type_data: u8 = 0;
pub const chunk_type_init: u8 = 1;
pub const chunk_type_init_ack: u8 = 2;
pub const chunk_type_sack: u8 = 3;
pub const chunk_type_cookie_echo: u8 = 10;
pub const chunk_type_cookie_ack: u8 = 11;
pub const chunk_type_reconfig: u8 = 130;

pub const reconfig_param_outgoing_ssn_reset: u16 = 13;
pub const reconfig_param_incoming_ssn_reset: u16 = 14;
pub const reconfig_param_ssn_tsn_reset: u16 = 15;
pub const reconfig_param_response: u16 = 16;
pub const reconfig_param_add_outgoing_streams: u16 = 17;
pub const reconfig_param_add_incoming_streams: u16 = 18;
pub const max_reconfig_parameters: usize = 2;

pub const param_state_cookie: u16 = 7;
pub const param_ecn_capable: u16 = 0x8000;
pub const param_random: u16 = 0x8002;
pub const param_supported_extensions: u16 = 0x8008;
pub const param_forward_tsn_supported: u16 = 0xc000;

/// SCTP DATA chunk flags (RFC 4960 Section 3.3.1).
pub const data_flag_end: u8 = 0x01;
pub const data_flag_begin: u8 = 0x02;
pub const data_flag_unordered: u8 = 0x04;
pub const data_flag_immediate: u8 = 0x08;
pub const data_flag_reserved_mask: u8 = 0xf0;

/// Payload Protocol Identifiers used by WebRTC Data Channels (RFC 8832).
pub const ppid_webrtc_dcep: u32 = 50;
pub const ppid_webrtc_string: u32 = 51;
pub const ppid_webrtc_binary: u32 = 53;
pub const ppid_webrtc_string_empty: u32 = 56;
pub const ppid_webrtc_binary_empty: u32 = 57;

const Crc32c = std.hash.crc.@"CRC-32/ISCSI";

pub const CommonHeader = struct {
    source_port: u16,
    destination_port: u16,
    verification_tag: u32,
    checksum: u32,
};

pub const ChunkView = struct {
    chunk_type: u8,
    flags: u8,
    /// Chunk body without the four-byte chunk header and without padding.
    payload: []const u8,
    /// Complete chunk including its four-byte header and trailing padding.
    wire: []const u8,
    offset: usize,
};

pub const ChunkIterator = struct {
    packet: []const u8,
    cursor: usize = common_header_length,
    count: usize = 0,

    pub fn init(packet: []const u8) ChunkIterator {
        return .{ .packet = packet };
    }

    pub fn remaining(self: *const ChunkIterator) usize {
        return self.packet.len - self.cursor;
    }

    pub fn next(self: *ChunkIterator) SctpError!?ChunkView {
        if (self.cursor == self.packet.len) return null;
        if (self.count >= max_chunks) return error.TooManyChunks;
        if (self.packet.len < common_header_length) return error.Truncated;
        const remaining_bytes = self.remaining();
        if (remaining_bytes < chunk_header_length) return error.Truncated;
        const offset = self.cursor;
        const declared_length = std.mem.readInt(
            u16,
            self.packet[offset + 2 ..][0..2],
            .big,
        );
        if (declared_length < chunk_header_length) return error.InvalidChunk;
        const unpadded_length: usize = declared_length;
        if (unpadded_length > remaining_bytes) return error.Truncated;
        const padded_length = paddedChunkLength(unpadded_length);
        if (padded_length > remaining_bytes) return error.Truncated;
        self.cursor += padded_length;
        self.count += 1;
        return .{
            .chunk_type = self.packet[offset],
            .flags = self.packet[offset + 1],
            .payload = self.packet[offset + chunk_header_length .. offset + unpadded_length],
            .wire = self.packet[offset .. offset + padded_length],
            .offset = offset,
        };
    }
};

pub const DataChunk = struct {
    flags: u8 = data_flag_begin | data_flag_end,
    tsn: u32,
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    user_data: []const u8,
};

pub const SackGapAckBlock = struct {
    start: u16,
    end: u16,
};

pub const SackChunk = struct {
    cumulative_tsn_ack: u32,
    advertised_receiver_window_credit: u32,
    gap_ack_blocks: []const SackGapAckBlock = &.{},
    duplicate_tsns: []const u32 = &.{},
};

pub const SackChunkView = struct {
    cumulative_tsn_ack: u32,
    advertised_receiver_window_credit: u32,
    gap_ack_count: u16,
    duplicate_tsn_count: u16,
    gap_ack_payload: []const u8,
    duplicate_tsn_payload: []const u8,

    pub fn gapAckBlock(self: *const SackChunkView, index: usize) SctpError!SackGapAckBlock {
        if (index >= @as(usize, self.gap_ack_count)) return error.InvalidSack;
        const offset = index * 4;
        return .{
            .start = std.mem.readInt(u16, self.gap_ack_payload[offset..][0..2], .big),
            .end = std.mem.readInt(u16, self.gap_ack_payload[offset + 2 ..][0..2], .big),
        };
    }

    pub fn duplicateTsn(self: *const SackChunkView, index: usize) SctpError!u32 {
        if (index >= @as(usize, self.duplicate_tsn_count)) return error.InvalidSack;
        const offset = index * 4;
        return std.mem.readInt(u32, self.duplicate_tsn_payload[offset..][0..4], .big);
    }
};

pub fn parseHeader(packet: []const u8) SctpError!CommonHeader {
    if (packet.len < common_header_length) return error.Truncated;
    if (packet.len > max_packet_bytes) return error.PacketTooLarge;
    return .{
        .source_port = std.mem.readInt(u16, packet[0..2], .big),
        .destination_port = std.mem.readInt(u16, packet[2..4], .big),
        .verification_tag = std.mem.readInt(u32, packet[4..8], .big),
        // SCTP stores CRC32c in little-endian byte order even though the rest
        // of the common header is network byte order.
        .checksum = std.mem.readInt(u32, packet[8..12], .little),
    };
}

pub fn computeChecksum(packet: []const u8) SctpError!u32 {
    if (packet.len < common_header_length) return error.Truncated;
    if (packet.len > max_packet_bytes) return error.PacketTooLarge;
    const zero_checksum = [_]u8{ 0, 0, 0, 0 };
    var crc = Crc32c.init();
    crc.update(packet[0..8]);
    crc.update(&zero_checksum);
    crc.update(packet[12..]);
    return crc.final();
}

pub fn validatePacket(packet: []const u8) SctpError!void {
    if (packet.len < common_header_length) return error.Truncated;
    if (packet.len > max_packet_bytes) return error.PacketTooLarge;
    if (packet.len % 4 != 0) return error.ProtocolViolation;
    var iterator = ChunkIterator.init(packet);
    var chunk_count: usize = 0;
    while (try iterator.next()) |_| chunk_count += 1;
    if (chunk_count == 0) return error.InvalidChunk;
    const header = try parseHeader(packet);
    if (header.checksum != try computeChecksum(packet)) {
        return error.InvalidChecksum;
    }
}

pub fn encodePacket(
    allocator: std.mem.Allocator,
    source_port: u16,
    destination_port: u16,
    verification_tag: u32,
    chunks: []const []const u8,
) SctpError![]u8 {
    if (chunks.len == 0) return error.InvalidChunk;
    if (chunks.len > max_chunks) return error.TooManyChunks;
    var total_length: usize = common_header_length;
    for (chunks) |chunk| {
        if (chunk.len < chunk_header_length or chunk.len % 4 != 0) {
            return error.InvalidChunk;
        }
        const declared_length = std.mem.readInt(u16, chunk[2..4], .big);
        if (declared_length < chunk_header_length or
            paddedChunkLength(declared_length) != chunk.len)
        {
            return error.InvalidChunk;
        }
        total_length = std.math.add(usize, total_length, chunk.len) catch
            return error.PacketTooLarge;
        if (total_length > max_packet_bytes) return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, total_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    std.mem.writeInt(u16, output[0..2], source_port, .big);
    std.mem.writeInt(u16, output[2..4], destination_port, .big);
    std.mem.writeInt(u32, output[4..8], verification_tag, .big);
    var cursor: usize = common_header_length;
    for (chunks) |chunk| {
        @memcpy(output[cursor .. cursor + chunk.len], chunk);
        cursor += chunk.len;
    }
    const checksum = try computeChecksum(output);
    std.mem.writeInt(u32, output[8..12], checksum, .little);
    return output;
}

pub fn encodeDataChunk(
    allocator: std.mem.Allocator,
    chunk: DataChunk,
) SctpError![]u8 {
    if ((chunk.flags & data_flag_reserved_mask) != 0) return error.InvalidChunk;
    const unpadded_length = std.math.add(
        usize,
        data_chunk_fixed_length,
        chunk.user_data.len,
    ) catch return error.PacketTooLarge;
    if (unpadded_length > std.math.maxInt(u16) or
        unpadded_length > max_packet_bytes - common_header_length)
    {
        return error.PacketTooLarge;
    }
    const padded_length = paddedChunkLength(unpadded_length);
    if (padded_length > max_packet_bytes - common_header_length) {
        return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, padded_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = chunk_type_data;
    output[1] = chunk.flags;
    std.mem.writeInt(u16, output[2..4], @intCast(unpadded_length), .big);
    std.mem.writeInt(u32, output[4..8], chunk.tsn, .big);
    std.mem.writeInt(u16, output[8..10], chunk.stream_id, .big);
    std.mem.writeInt(u16, output[10..12], chunk.stream_sequence, .big);
    std.mem.writeInt(u32, output[12..16], chunk.ppid, .big);
    @memcpy(output[16 .. 16 + chunk.user_data.len], chunk.user_data);
    return output;
}

pub fn decodeDataChunk(view: ChunkView) SctpError!DataChunk {
    if (view.chunk_type != chunk_type_data) return error.InvalidChunk;
    if ((view.flags & data_flag_reserved_mask) != 0) return error.InvalidChunk;
    if (view.payload.len < 12) return error.InvalidChunk;
    return .{
        .flags = view.flags,
        .tsn = std.mem.readInt(u32, view.payload[0..4], .big),
        .stream_id = std.mem.readInt(u16, view.payload[4..6], .big),
        .stream_sequence = std.mem.readInt(u16, view.payload[6..8], .big),
        .ppid = std.mem.readInt(u32, view.payload[8..12], .big),
        .user_data = view.payload[12..],
    };
}

pub fn encodeSackChunk(
    allocator: std.mem.Allocator,
    chunk: SackChunk,
) SctpError![]u8 {
    if (chunk.gap_ack_blocks.len > std.math.maxInt(u16) or
        chunk.duplicate_tsns.len > std.math.maxInt(u16))
    {
        return error.PacketTooLarge;
    }
    var previous_end: ?u16 = null;
    for (chunk.gap_ack_blocks) |block| {
        if (block.start > block.end) return error.InvalidSack;
        if (previous_end) |end| {
            if (block.start <= end) return error.InvalidSack;
        }
        previous_end = block.end;
    }
    const blocks_bytes = std.math.mul(
        usize,
        chunk.gap_ack_blocks.len,
        4,
    ) catch return error.PacketTooLarge;
    const duplicates_bytes = std.math.mul(
        usize,
        chunk.duplicate_tsns.len,
        4,
    ) catch return error.PacketTooLarge;
    const unpadded_length = std.math.add(
        usize,
        sack_chunk_fixed_length,
        blocks_bytes + duplicates_bytes,
    ) catch return error.PacketTooLarge;
    if (unpadded_length > std.math.maxInt(u16) or
        unpadded_length > max_packet_bytes - common_header_length)
    {
        return error.PacketTooLarge;
    }
    const padded_length = paddedChunkLength(unpadded_length);
    if (padded_length > max_packet_bytes - common_header_length) {
        return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, padded_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = chunk_type_sack;
    output[1] = 0;
    std.mem.writeInt(u16, output[2..4], @intCast(unpadded_length), .big);
    std.mem.writeInt(u32, output[4..8], chunk.cumulative_tsn_ack, .big);
    std.mem.writeInt(
        u32,
        output[8..12],
        chunk.advertised_receiver_window_credit,
        .big,
    );
    std.mem.writeInt(
        u16,
        output[12..14],
        @intCast(chunk.gap_ack_blocks.len),
        .big,
    );
    std.mem.writeInt(
        u16,
        output[14..16],
        @intCast(chunk.duplicate_tsns.len),
        .big,
    );
    var cursor: usize = sack_chunk_fixed_length;
    for (chunk.gap_ack_blocks) |block| {
        std.mem.writeInt(u16, output[cursor..][0..2], block.start, .big);
        std.mem.writeInt(u16, output[cursor + 2 ..][0..2], block.end, .big);
        cursor += 4;
    }
    for (chunk.duplicate_tsns) |tsn| {
        std.mem.writeInt(u32, output[cursor..][0..4], tsn, .big);
        cursor += 4;
    }
    return output;
}

pub fn decodeSackChunk(view: ChunkView) SctpError!SackChunkView {
    if (view.chunk_type != chunk_type_sack or view.flags != 0) {
        return error.InvalidSack;
    }
    if (view.payload.len < 12) return error.InvalidSack;
    const gap_ack_count = std.mem.readInt(u16, view.payload[8..10], .big);
    const duplicate_tsn_count = std.mem.readInt(u16, view.payload[10..12], .big);
    const gap_bytes = @as(usize, gap_ack_count) * 4;
    const duplicate_bytes = @as(usize, duplicate_tsn_count) * 4;
    if (view.payload.len != 12 + gap_bytes + duplicate_bytes) {
        return error.InvalidSack;
    }
    const gap_payload = view.payload[12 .. 12 + gap_bytes];
    const duplicate_payload = view.payload[12 + gap_bytes ..];
    var previous_end: ?u16 = null;
    var index: usize = 0;
    while (index < @as(usize, gap_ack_count)) : (index += 1) {
        const offset = index * 4;
        const start = std.mem.readInt(u16, gap_payload[offset..][0..2], .big);
        const end = std.mem.readInt(u16, gap_payload[offset + 2 ..][0..2], .big);
        if (start > end) return error.InvalidSack;
        if (previous_end) |previous| {
            if (start <= previous) return error.InvalidSack;
        }
        previous_end = end;
    }
    return .{
        .cumulative_tsn_ack = std.mem.readInt(u32, view.payload[0..4], .big),
        .advertised_receiver_window_credit = std.mem.readInt(u32, view.payload[4..8], .big),
        .gap_ack_count = gap_ack_count,
        .duplicate_tsn_count = duplicate_tsn_count,
        .gap_ack_payload = gap_payload,
        .duplicate_tsn_payload = duplicate_payload,
    };
}

fn paddedChunkLength(length: usize) usize {
    return (length + 3) & ~@as(usize, 3);
}

pub const InitParameter = struct {
    param_type: u16,
    value: []const u8,
};

pub const InitChunk = struct {
    initiate_tag: u32,
    advertised_receiver_window_credit: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    initial_tsn: u32,
    parameters: []const InitParameter = &.{},
};

pub const InitChunkView = struct {
    chunk_type: u8,
    initiate_tag: u32,
    advertised_receiver_window_credit: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    initial_tsn: u32,
    parameters: []const u8,
};

pub const ParameterView = struct {
    param_type: u16,
    value: []const u8,
    wire: []const u8,
};

pub const ParameterIterator = struct {
    bytes: []const u8,
    cursor: usize = 0,
    count: usize = 0,

    pub fn init(bytes: []const u8) ParameterIterator {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *ParameterIterator) SctpError!?ParameterView {
        if (self.cursor == self.bytes.len) return null;
        if (self.count >= max_parameters) return error.TooManyParameters;
        const remaining_bytes = self.bytes.len - self.cursor;
        if (remaining_bytes < 4) return error.Truncated;
        const offset = self.cursor;
        const declared_length = std.mem.readInt(
            u16,
            self.bytes[offset + 2 ..][0..2],
            .big,
        );
        if (declared_length < 4) return error.InvalidParameter;
        const unpadded_length: usize = declared_length;
        if (unpadded_length > remaining_bytes) return error.Truncated;
        const padded_length = paddedChunkLength(unpadded_length);
        if (padded_length > remaining_bytes) return error.Truncated;
        self.cursor += padded_length;
        self.count += 1;
        return .{
            .param_type = std.mem.readInt(u16, self.bytes[offset..][0..2], .big),
            .value = self.bytes[offset + 4 .. offset + unpadded_length],
            .wire = self.bytes[offset .. offset + padded_length],
        };
    }
};

pub fn encodeInitChunk(
    allocator: std.mem.Allocator,
    chunk: InitChunk,
) SctpError![]u8 {
    return encodeInitLike(allocator, chunk_type_init, chunk);
}

pub fn encodeInitAckChunk(
    allocator: std.mem.Allocator,
    chunk: InitChunk,
) SctpError![]u8 {
    return encodeInitLike(allocator, chunk_type_init_ack, chunk);
}

fn encodeInitLike(
    allocator: std.mem.Allocator,
    chunk_type: u8,
    chunk: InitChunk,
) SctpError![]u8 {
    if (chunk.parameters.len > max_parameters) return error.TooManyParameters;
    var parameters_length: usize = 0;
    for (chunk.parameters) |parameter| {
        if (parameter.value.len > std.math.maxInt(u16) - 4) {
            return error.PacketTooLarge;
        }
        const parameter_length = 4 + parameter.value.len;
        const padded_length = paddedChunkLength(parameter_length);
        parameters_length = std.math.add(
            usize,
            parameters_length,
            padded_length,
        ) catch return error.PacketTooLarge;
    }
    const unpadded_length = std.math.add(
        usize,
        init_chunk_fixed_length,
        parameters_length,
    ) catch return error.PacketTooLarge;
    if (unpadded_length > std.math.maxInt(u16) or
        unpadded_length > max_packet_bytes - common_header_length)
    {
        return error.PacketTooLarge;
    }
    const padded_length = paddedChunkLength(unpadded_length);
    if (padded_length > max_packet_bytes - common_header_length) {
        return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, padded_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = chunk_type;
    output[1] = 0;
    std.mem.writeInt(u16, output[2..4], @intCast(unpadded_length), .big);
    std.mem.writeInt(u32, output[4..8], chunk.initiate_tag, .big);
    std.mem.writeInt(
        u32,
        output[8..12],
        chunk.advertised_receiver_window_credit,
        .big,
    );
    std.mem.writeInt(u16, output[12..14], chunk.outbound_streams, .big);
    std.mem.writeInt(u16, output[14..16], chunk.inbound_streams, .big);
    std.mem.writeInt(u32, output[16..20], chunk.initial_tsn, .big);
    var cursor: usize = init_chunk_fixed_length;
    for (chunk.parameters) |parameter| {
        const parameter_length = 4 + parameter.value.len;
        std.mem.writeInt(u16, output[cursor..][0..2], parameter.param_type, .big);
        std.mem.writeInt(
            u16,
            output[cursor + 2 ..][0..2],
            @intCast(parameter_length),
            .big,
        );
        @memcpy(
            output[cursor + 4 .. cursor + 4 + parameter.value.len],
            parameter.value,
        );
        cursor += paddedChunkLength(parameter_length);
    }
    return output;
}

pub fn decodeInitChunk(view: ChunkView) SctpError!InitChunkView {
    if (view.chunk_type != chunk_type_init and view.chunk_type != chunk_type_init_ack) {
        return error.UnexpectedChunk;
    }
    if (view.flags != 0 or view.payload.len < 16) return error.InvalidChunk;
    const parameters = view.payload[16..];
    var iterator = ParameterIterator.init(parameters);
    while (try iterator.next()) |_| {}
    return .{
        .chunk_type = view.chunk_type,
        .initiate_tag = std.mem.readInt(u32, view.payload[0..4], .big),
        .advertised_receiver_window_credit = std.mem.readInt(u32, view.payload[4..8], .big),
        .outbound_streams = std.mem.readInt(u16, view.payload[8..10], .big),
        .inbound_streams = std.mem.readInt(u16, view.payload[10..12], .big),
        .initial_tsn = std.mem.readInt(u32, view.payload[12..16], .big),
        .parameters = parameters,
    };
}

pub fn findInitParameter(
    parameters: []const u8,
    param_type: u16,
) SctpError!?[]const u8 {
    var iterator = ParameterIterator.init(parameters);
    while (try iterator.next()) |parameter| {
        if (parameter.param_type == param_type) return parameter.value;
    }
    return null;
}

pub fn encodeCookieEchoChunk(
    allocator: std.mem.Allocator,
    cookie: []const u8,
) SctpError![]u8 {
    if (cookie.len == 0 or cookie.len > max_cookie_length) {
        return error.InvalidStateCookie;
    }
    const unpadded_length = 4 + cookie.len;
    if (unpadded_length > std.math.maxInt(u16) or
        unpadded_length > max_packet_bytes - common_header_length)
    {
        return error.PacketTooLarge;
    }
    const padded_length = paddedChunkLength(unpadded_length);
    if (padded_length > max_packet_bytes - common_header_length) {
        return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, padded_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = chunk_type_cookie_echo;
    output[1] = 0;
    std.mem.writeInt(u16, output[2..4], @intCast(unpadded_length), .big);
    @memcpy(output[4 .. 4 + cookie.len], cookie);
    return output;
}

pub fn decodeCookieEchoChunk(view: ChunkView) SctpError![]const u8 {
    if (view.chunk_type != chunk_type_cookie_echo) return error.UnexpectedChunk;
    if (view.flags != 0 or view.payload.len == 0 or
        view.payload.len > max_cookie_length)
    {
        return error.InvalidStateCookie;
    }
    return view.payload;
}

pub fn encodeCookieAckChunk(allocator: std.mem.Allocator) SctpError![]u8 {
    const output = try allocator.alloc(u8, chunk_header_length);
    errdefer allocator.free(output);
    output[0] = chunk_type_cookie_ack;
    output[1] = 0;
    std.mem.writeInt(u16, output[2..4], chunk_header_length, .big);
    return output;
}

pub fn decodeCookieAckChunk(view: ChunkView) SctpError!void {
    if (view.chunk_type != chunk_type_cookie_ack) return error.UnexpectedChunk;
    if (view.flags != 0 or view.payload.len != 0) return error.InvalidChunk;
}

pub const ReconfigResult = enum(u32) {
    success_nothing_to_do = 0,
    success_performed = 1,
    denied = 2,
    error_wrong_ssn = 3,
    error_request_in_progress = 4,
    error_bad_sequence_number = 5,
    in_progress = 6,

    fn fromInt(value: u32) SctpError!ReconfigResult {
        return switch (value) {
            0 => .success_nothing_to_do,
            1 => .success_performed,
            2 => .denied,
            3 => .error_wrong_ssn,
            4 => .error_request_in_progress,
            5 => .error_bad_sequence_number,
            6 => .in_progress,
            else => error.InvalidReconfig,
        };
    }
};

pub const ReconfigNextTsns = struct {
    sender_next_tsn: u32,
    receiver_next_tsn: u32,
};

pub const OutgoingSsnResetRequest = struct {
    request_sequence: u32,
    response_sequence: u32,
    sender_last_tsn: u32,
    streams: []const u16 = &.{},
};

pub const IncomingSsnResetRequest = struct {
    request_sequence: u32,
    streams: []const u16 = &.{},
};

pub const SsnTsnResetRequest = struct {
    request_sequence: u32,
};

pub const ReconfigurationResponse = struct {
    response_sequence: u32,
    result: ReconfigResult,
    next_tsns: ?ReconfigNextTsns = null,
};

pub const AddStreamsRequest = struct {
    request_sequence: u32,
    number_of_new_streams: u16,
};

pub const ReconfigParameter = union(enum) {
    outgoing_ssn_reset: OutgoingSsnResetRequest,
    incoming_ssn_reset: IncomingSsnResetRequest,
    ssn_tsn_reset: SsnTsnResetRequest,
    response: ReconfigurationResponse,
    add_outgoing_streams: AddStreamsRequest,
    add_incoming_streams: AddStreamsRequest,
};

pub const ReconfigChunk = struct {
    parameters: []const ReconfigParameter,
};

pub const ReconfigStreamList = struct {
    bytes: []const u8,

    pub fn count(self: *const ReconfigStreamList) usize {
        return self.bytes.len / 2;
    }

    pub fn at(self: *const ReconfigStreamList, index: usize) SctpError!u16 {
        if (index >= self.count()) return error.InvalidReconfig;
        return std.mem.readInt(u16, self.bytes[index * 2 ..][0..2], .big);
    }
};

pub const OutgoingSsnResetView = struct {
    request_sequence: u32,
    response_sequence: u32,
    sender_last_tsn: u32,
    streams: ReconfigStreamList,
};

pub const IncomingSsnResetView = struct {
    request_sequence: u32,
    streams: ReconfigStreamList,
};

pub const SsnTsnResetView = struct {
    request_sequence: u32,
};

pub const ReconfigurationResponseView = struct {
    response_sequence: u32,
    result: ReconfigResult,
    next_tsns: ?ReconfigNextTsns,
};

pub const AddStreamsRequestView = struct {
    request_sequence: u32,
    number_of_new_streams: u16,
};

pub const ReconfigParameterView = union(enum) {
    outgoing_ssn_reset: OutgoingSsnResetView,
    incoming_ssn_reset: IncomingSsnResetView,
    ssn_tsn_reset: SsnTsnResetView,
    response: ReconfigurationResponseView,
    add_outgoing_streams: AddStreamsRequestView,
    add_incoming_streams: AddStreamsRequestView,
};

pub const ReconfigChunkView = struct {
    parameters: [max_reconfig_parameters]ReconfigParameterView,
    parameter_count: usize,

    pub fn slice(self: *const ReconfigChunkView) []const ReconfigParameterView {
        return self.parameters[0..self.parameter_count];
    }
};

pub fn encodeReconfigChunk(
    allocator: std.mem.Allocator,
    chunk: ReconfigChunk,
) SctpError![]u8 {
    if (chunk.parameters.len == 0 or
        chunk.parameters.len > max_reconfig_parameters)
    {
        return error.InvalidReconfig;
    }
    try validateReconfigParameterTags(chunk.parameters);
    var parameters_length: usize = 0;
    for (chunk.parameters) |parameter| {
        const value_length = try reconfigParameterValueLength(parameter);
        if (value_length > std.math.maxInt(u16) - 4) return error.PacketTooLarge;
        const padded_length = paddedChunkLength(4 + value_length);
        parameters_length = std.math.add(
            usize,
            parameters_length,
            padded_length,
        ) catch return error.PacketTooLarge;
    }
    const unpadded_length = std.math.add(usize, 4, parameters_length) catch
        return error.PacketTooLarge;
    if (unpadded_length > std.math.maxInt(u16) or
        unpadded_length > max_packet_bytes - common_header_length)
    {
        return error.PacketTooLarge;
    }
    const padded_length = paddedChunkLength(unpadded_length);
    if (padded_length > max_packet_bytes - common_header_length) {
        return error.PacketTooLarge;
    }
    const output = try allocator.alloc(u8, padded_length);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = chunk_type_reconfig;
    output[1] = 0;
    std.mem.writeInt(u16, output[2..4], @intCast(unpadded_length), .big);
    var cursor: usize = 4;
    for (chunk.parameters) |parameter| {
        const value_length = try reconfigParameterValueLength(parameter);
        const parameter_length = 4 + value_length;
        const parameter_type: u16 = switch (parameter) {
            .outgoing_ssn_reset => reconfig_param_outgoing_ssn_reset,
            .incoming_ssn_reset => reconfig_param_incoming_ssn_reset,
            .ssn_tsn_reset => reconfig_param_ssn_tsn_reset,
            .response => reconfig_param_response,
            .add_outgoing_streams => reconfig_param_add_outgoing_streams,
            .add_incoming_streams => reconfig_param_add_incoming_streams,
        };
        std.mem.writeInt(u16, output[cursor..][0..2], parameter_type, .big);
        std.mem.writeInt(
            u16,
            output[cursor + 2 ..][0..2],
            @intCast(parameter_length),
            .big,
        );
        const value = output[cursor + 4 .. cursor + parameter_length];
        switch (parameter) {
            .outgoing_ssn_reset => |request| {
                std.mem.writeInt(u32, value[0..4], request.request_sequence, .big);
                std.mem.writeInt(u32, value[4..8], request.response_sequence, .big);
                std.mem.writeInt(u32, value[8..12], request.sender_last_tsn, .big);
                for (request.streams, 0..) |stream, index| {
                    std.mem.writeInt(
                        u16,
                        value[12 + index * 2 ..][0..2],
                        stream,
                        .big,
                    );
                }
            },
            .incoming_ssn_reset => |request| {
                std.mem.writeInt(u32, value[0..4], request.request_sequence, .big);
                for (request.streams, 0..) |stream, index| {
                    std.mem.writeInt(
                        u16,
                        value[4 + index * 2 ..][0..2],
                        stream,
                        .big,
                    );
                }
            },
            .ssn_tsn_reset => |request| {
                std.mem.writeInt(u32, value[0..4], request.request_sequence, .big);
            },
            .response => |response| {
                std.mem.writeInt(u32, value[0..4], response.response_sequence, .big);
                std.mem.writeInt(
                    u32,
                    value[4..8],
                    @backingInt(response.result),
                    .big,
                );
                if (response.next_tsns) |next_tsns| {
                    std.mem.writeInt(u32, value[8..12], next_tsns.sender_next_tsn, .big);
                    std.mem.writeInt(
                        u32,
                        value[12..16],
                        next_tsns.receiver_next_tsn,
                        .big,
                    );
                }
            },
            .add_outgoing_streams => |request| {
                std.mem.writeInt(u32, value[0..4], request.request_sequence, .big);
                std.mem.writeInt(
                    u16,
                    value[4..6],
                    request.number_of_new_streams,
                    .big,
                );
            },
            .add_incoming_streams => |request| {
                std.mem.writeInt(u32, value[0..4], request.request_sequence, .big);
                std.mem.writeInt(
                    u16,
                    value[4..6],
                    request.number_of_new_streams,
                    .big,
                );
            },
        }
        cursor += paddedChunkLength(parameter_length);
    }
    return output;
}

pub fn decodeReconfigChunk(view: ChunkView) SctpError!ReconfigChunkView {
    if (view.chunk_type != chunk_type_reconfig) return error.UnexpectedChunk;
    if (view.payload.len == 0) return error.InvalidReconfig;
    var parameters: [max_reconfig_parameters]ReconfigParameterView = undefined;
    var parameter_count: usize = 0;
    var cursor: usize = 0;
    while (cursor < view.payload.len) {
        if (parameter_count >= max_reconfig_parameters) {
            return error.InvalidReconfig;
        }
        const remaining = view.payload.len - cursor;
        if (remaining < 4) return error.Truncated;
        const parameter_type = std.mem.readInt(
            u16,
            view.payload[cursor..][0..2],
            .big,
        );
        const parameter_length = std.mem.readInt(
            u16,
            view.payload[cursor + 2 ..][0..2],
            .big,
        );
        if (parameter_length < 4) return error.InvalidReconfig;
        const unpadded_length: usize = parameter_length;
        if (unpadded_length > remaining) return error.Truncated;
        const padded_length = paddedChunkLength(unpadded_length);
        if (padded_length > remaining) return error.Truncated;
        const value = view.payload[cursor + 4 .. cursor + unpadded_length];
        parameters[parameter_count] = try decodeReconfigParameter(
            parameter_type,
            value,
        );
        parameter_count += 1;
        cursor += padded_length;
    }
    if (parameter_count == 0) return error.InvalidReconfig;
    try validateReconfigViewTags(parameters[0..parameter_count]);
    return .{
        .parameters = parameters,
        .parameter_count = parameter_count,
    };
}

fn reconfigParameterValueLength(parameter: ReconfigParameter) SctpError!usize {
    return switch (parameter) {
        .outgoing_ssn_reset => |request| blk: {
            const streams_length = std.math.mul(usize, request.streams.len, 2) catch
                return error.PacketTooLarge;
            break :blk std.math.add(usize, 12, streams_length) catch
                return error.PacketTooLarge;
        },
        .incoming_ssn_reset => |request| blk: {
            const streams_length = std.math.mul(usize, request.streams.len, 2) catch
                return error.PacketTooLarge;
            break :blk std.math.add(usize, 4, streams_length) catch
                return error.PacketTooLarge;
        },
        .ssn_tsn_reset => 4,
        .response => |response| if (response.next_tsns == null) 8 else 16,
        .add_outgoing_streams, .add_incoming_streams => 8,
    };
}

fn decodeReconfigParameter(
    parameter_type: u16,
    value: []const u8,
) SctpError!ReconfigParameterView {
    return switch (parameter_type) {
        reconfig_param_outgoing_ssn_reset => blk: {
            if (value.len < 12 or (value.len - 12) % 2 != 0) {
                return error.InvalidReconfig;
            }
            break :blk .{ .outgoing_ssn_reset = .{
                .request_sequence = std.mem.readInt(u32, value[0..4], .big),
                .response_sequence = std.mem.readInt(u32, value[4..8], .big),
                .sender_last_tsn = std.mem.readInt(u32, value[8..12], .big),
                .streams = .{ .bytes = value[12..] },
            } };
        },
        reconfig_param_incoming_ssn_reset => blk: {
            if (value.len < 4 or (value.len - 4) % 2 != 0) {
                return error.InvalidReconfig;
            }
            break :blk .{ .incoming_ssn_reset = .{
                .request_sequence = std.mem.readInt(u32, value[0..4], .big),
                .streams = .{ .bytes = value[4..] },
            } };
        },
        reconfig_param_ssn_tsn_reset => blk: {
            if (value.len != 4) return error.InvalidReconfig;
            break :blk .{ .ssn_tsn_reset = .{
                .request_sequence = std.mem.readInt(u32, value[0..4], .big),
            } };
        },
        reconfig_param_response => blk: {
            if (value.len != 8 and value.len != 16) return error.InvalidReconfig;
            break :blk .{ .response = .{
                .response_sequence = std.mem.readInt(u32, value[0..4], .big),
                .result = try ReconfigResult.fromInt(
                    std.mem.readInt(u32, value[4..8], .big),
                ),
                .next_tsns = if (value.len == 16) .{
                    .sender_next_tsn = std.mem.readInt(u32, value[8..12], .big),
                    .receiver_next_tsn = std.mem.readInt(u32, value[12..16], .big),
                } else null,
            } };
        },
        reconfig_param_add_outgoing_streams => blk: {
            if (value.len != 8) return error.InvalidReconfig;
            break :blk .{ .add_outgoing_streams = .{
                .request_sequence = std.mem.readInt(u32, value[0..4], .big),
                .number_of_new_streams = std.mem.readInt(u16, value[4..6], .big),
            } };
        },
        reconfig_param_add_incoming_streams => blk: {
            if (value.len != 8) return error.InvalidReconfig;
            break :blk .{ .add_incoming_streams = .{
                .request_sequence = std.mem.readInt(u32, value[0..4], .big),
                .number_of_new_streams = std.mem.readInt(u16, value[4..6], .big),
            } };
        },
        else => error.UnsupportedReconfigParameter,
    };
}

fn validateReconfigParameterTags(
    parameters: []const ReconfigParameter,
) SctpError!void {
    if (parameters.len == 1) return;
    const first = std.meta.activeTag(parameters[0]);
    const second = std.meta.activeTag(parameters[1]);
    if (first == .outgoing_ssn_reset and second == .incoming_ssn_reset) return;
    if (first == .add_outgoing_streams and second == .add_incoming_streams) return;
    if (first == .response and second == .outgoing_ssn_reset) return;
    if (first == .response and second == .response) return;
    return error.InvalidReconfig;
}

fn validateReconfigViewTags(
    parameters: []const ReconfigParameterView,
) SctpError!void {
    if (parameters.len == 1) return;
    const first = std.meta.activeTag(parameters[0]);
    const second = std.meta.activeTag(parameters[1]);
    if (first == .outgoing_ssn_reset and second == .incoming_ssn_reset) return;
    if (first == .add_outgoing_streams and second == .add_incoming_streams) return;
    if (first == .response and second == .outgoing_ssn_reset) return;
    if (first == .response and second == .response) return;
    return error.InvalidReconfig;
}

pub const AssociationRole = enum(u8) {
    client,
    server,
};

pub const AssociationState = enum(u8) {
    closed,
    server_wait_init,
    client_wait_init_ack,
    server_wait_cookie_echo,
    client_wait_cookie_ack,
    established,
    failed,
};

pub const AssociationConfig = struct {
    role: AssociationRole,
    local_port: u16 = default_webrtc_sctp_port,
    remote_port: u16 = default_webrtc_sctp_port,
    local_verification_tag: u32,
    local_initial_tsn: u32,
    outbound_streams: u16 = 1024,
    inbound_streams: u16 = 1024,
    advertised_receiver_window_credit: u32 = 65_536,

    pub fn validate(self: *const AssociationConfig) SctpError!void {
        if (self.local_port == 0 or self.remote_port == 0) return error.InvalidArgument;
        if (self.local_verification_tag == 0) return error.InvalidArgument;
        if (self.outbound_streams == 0 or self.inbound_streams == 0) {
            return error.InvalidArgument;
        }
        if (self.advertised_receiver_window_credit == 0) return error.InvalidArgument;
    }
};

pub const AssociationOutcome = struct {
    datagram: ?[]u8 = null,
    completed: bool = false,

    pub fn deinit(self: *AssociationOutcome, allocator: std.mem.Allocator) void {
        if (self.datagram) |bytes| allocator.free(bytes);
        self.* = undefined;
    }
};

const handshake_cookie_length: usize = 24;

pub const Association = struct {
    allocator: std.mem.Allocator,
    role: AssociationRole,
    state: AssociationState = .closed,
    local_port: u16,
    remote_port: u16,
    local_verification_tag: u32,
    remote_verification_tag: u32 = 0,
    local_initial_tsn: u32,
    remote_initial_tsn: u32 = 0,
    local_outbound_streams: u16,
    local_inbound_streams: u16,
    remote_outbound_streams: u16 = 0,
    remote_inbound_streams: u16 = 0,
    advertised_receiver_window_credit: u32,
    server_cookie: [handshake_cookie_length]u8 = @splat(0),
    server_cookie_length: usize = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        config: AssociationConfig,
    ) SctpError!Association {
        try config.validate();
        return .{
            .allocator = allocator,
            .role = config.role,
            .local_port = config.local_port,
            .remote_port = config.remote_port,
            .local_verification_tag = config.local_verification_tag,
            .local_initial_tsn = config.local_initial_tsn,
            .local_outbound_streams = config.outbound_streams,
            .local_inbound_streams = config.inbound_streams,
            .advertised_receiver_window_credit = config.advertised_receiver_window_credit,
        };
    }

    pub fn deinit(self: *Association) void {
        self.* = undefined;
    }

    pub fn start(self: *Association) SctpError!AssociationOutcome {
        if (self.state != .closed) return error.InvalidState;
        switch (self.role) {
            .client => {
                const chunk = try encodeInitChunk(self.allocator, .{
                    .initiate_tag = self.local_verification_tag,
                    .advertised_receiver_window_credit = self.advertised_receiver_window_credit,
                    .outbound_streams = self.local_outbound_streams,
                    .inbound_streams = self.local_inbound_streams,
                    .initial_tsn = self.local_initial_tsn,
                });
                defer self.allocator.free(chunk);
                const chunks = [_][]const u8{chunk};
                const packet = try encodePacket(
                    self.allocator,
                    self.local_port,
                    self.remote_port,
                    0,
                    &chunks,
                );
                self.state = .client_wait_init_ack;
                return .{ .datagram = packet };
            },
            .server => {
                self.state = .server_wait_init;
                return .{};
            },
        }
    }

    pub fn handlePacket(
        self: *Association,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SctpError!AssociationOutcome {
        try validatePacket(input);
        const header = try parseHeader(input);
        if (header.source_port != self.remote_port or
            header.destination_port != self.local_port)
        {
            return error.ProtocolViolation;
        }
        var iterator = ChunkIterator.init(input);
        const chunk = (try iterator.next()) orelse return error.InvalidChunk;
        if ((try iterator.next()) != null) return error.InvalidChunk;
        return switch (self.state) {
            .client_wait_init_ack => self.handleInitAck(allocator, header, chunk),
            .client_wait_cookie_ack => self.handleCookieAck(header, chunk),
            .server_wait_init => self.handleInit(allocator, header, chunk),
            .server_wait_cookie_echo => self.handleCookieEcho(allocator, header, chunk),
            else => error.InvalidState,
        };
    }

    fn handleInit(
        self: *Association,
        allocator: std.mem.Allocator,
        header: CommonHeader,
        chunk: ChunkView,
    ) SctpError!AssociationOutcome {
        if (header.verification_tag != 0) return error.InvalidVerificationTag;
        if (chunk.chunk_type != chunk_type_init) return error.UnexpectedChunk;
        const init_chunk = try decodeInitChunk(chunk);
        if (init_chunk.initiate_tag == 0 or
            init_chunk.outbound_streams == 0 or
            init_chunk.inbound_streams == 0)
        {
            return error.InvalidChunk;
        }
        self.remote_verification_tag = init_chunk.initiate_tag;
        self.remote_initial_tsn = init_chunk.initial_tsn;
        self.remote_outbound_streams = init_chunk.outbound_streams;
        self.remote_inbound_streams = init_chunk.inbound_streams;
        self.writeServerCookie();
        const cookie = self.server_cookie[0..self.server_cookie_length];
        const parameters = [_]InitParameter{.{
            .param_type = param_state_cookie,
            .value = cookie,
        }};
        const ack_chunk = try encodeInitAckChunk(allocator, .{
            .initiate_tag = self.local_verification_tag,
            .advertised_receiver_window_credit = self.advertised_receiver_window_credit,
            .outbound_streams = self.local_outbound_streams,
            .inbound_streams = self.local_inbound_streams,
            .initial_tsn = self.local_initial_tsn,
            .parameters = &parameters,
        });
        defer allocator.free(ack_chunk);
        const chunks = [_][]const u8{ack_chunk};
        const packet = try encodePacket(
            allocator,
            self.local_port,
            self.remote_port,
            self.remote_verification_tag,
            &chunks,
        );
        self.state = .server_wait_cookie_echo;
        return .{ .datagram = packet };
    }

    fn handleInitAck(
        self: *Association,
        allocator: std.mem.Allocator,
        header: CommonHeader,
        chunk: ChunkView,
    ) SctpError!AssociationOutcome {
        if (header.verification_tag != self.local_verification_tag) {
            return error.InvalidVerificationTag;
        }
        if (chunk.chunk_type != chunk_type_init_ack) return error.UnexpectedChunk;
        const ack = try decodeInitChunk(chunk);
        if (ack.initiate_tag == 0 or
            ack.outbound_streams == 0 or
            ack.inbound_streams == 0)
        {
            return error.InvalidChunk;
        }
        const cookie = (try findInitParameter(ack.parameters, param_state_cookie)) orelse
            return error.MissingStateCookie;
        if (cookie.len == 0 or cookie.len > max_cookie_length) {
            return error.InvalidStateCookie;
        }
        self.remote_verification_tag = ack.initiate_tag;
        self.remote_initial_tsn = ack.initial_tsn;
        self.remote_outbound_streams = ack.outbound_streams;
        self.remote_inbound_streams = ack.inbound_streams;
        const echo_chunk = try encodeCookieEchoChunk(allocator, cookie);
        defer allocator.free(echo_chunk);
        const chunks = [_][]const u8{echo_chunk};
        const packet = try encodePacket(
            allocator,
            self.local_port,
            self.remote_port,
            self.remote_verification_tag,
            &chunks,
        );
        self.state = .client_wait_cookie_ack;
        return .{ .datagram = packet };
    }

    fn handleCookieEcho(
        self: *Association,
        allocator: std.mem.Allocator,
        header: CommonHeader,
        chunk: ChunkView,
    ) SctpError!AssociationOutcome {
        if (header.verification_tag != self.local_verification_tag) {
            return error.InvalidVerificationTag;
        }
        const cookie = try decodeCookieEchoChunk(chunk);
        if (cookie.len != self.server_cookie_length or
            !std.mem.eql(u8, cookie, self.server_cookie[0..self.server_cookie_length]))
        {
            return error.InvalidStateCookie;
        }
        const ack_chunk = try encodeCookieAckChunk(allocator);
        defer allocator.free(ack_chunk);
        const chunks = [_][]const u8{ack_chunk};
        const packet = try encodePacket(
            allocator,
            self.local_port,
            self.remote_port,
            self.remote_verification_tag,
            &chunks,
        );
        self.state = .established;
        return .{ .datagram = packet, .completed = true };
    }

    fn handleCookieAck(
        self: *Association,
        header: CommonHeader,
        chunk: ChunkView,
    ) SctpError!AssociationOutcome {
        if (header.verification_tag != self.local_verification_tag) {
            return error.InvalidVerificationTag;
        }
        try decodeCookieAckChunk(chunk);
        self.state = .established;
        return .{ .completed = true };
    }

    fn writeServerCookie(self: *Association) void {
        var cookie: [handshake_cookie_length]u8 = undefined;
        std.mem.writeInt(u32, cookie[0..4], self.remote_verification_tag, .big);
        std.mem.writeInt(u32, cookie[4..8], self.local_verification_tag, .big);
        std.mem.writeInt(u32, cookie[8..12], self.remote_initial_tsn, .big);
        std.mem.writeInt(u32, cookie[12..16], self.local_initial_tsn, .big);
        std.mem.writeInt(u16, cookie[16..18], self.remote_outbound_streams, .big);
        std.mem.writeInt(u16, cookie[18..20], self.remote_inbound_streams, .big);
        std.mem.writeInt(u16, cookie[20..22], self.local_outbound_streams, .big);
        std.mem.writeInt(u16, cookie[22..24], self.local_inbound_streams, .big);
        self.server_cookie = cookie;
        self.server_cookie_length = handshake_cookie_length;
    }
};

test "SCTP CRC32c uses the standard Castagnoli check value" {
    try std.testing.expectEqual(@as(u32, 0xe306_9283), Crc32c.hash("123456789"));
}

test "SCTP DATA and SACK chunks round trip inside a checksummed packet" {
    const allocator = std.testing.allocator;
    const user_data = [_]u8{ 0xde, 0xad, 0xbe };
    const data_wire = try encodeDataChunk(allocator, .{
        .flags = data_flag_unordered | data_flag_begin | data_flag_end,
        .tsn = 0x0102_0304,
        .stream_id = 7,
        .stream_sequence = 0x1234,
        .ppid = ppid_webrtc_binary,
        .user_data = &user_data,
    });
    defer allocator.free(data_wire);
    try std.testing.expectEqual(@as(usize, 20), data_wire.len);
    try std.testing.expectEqual(@as(u8, 0), data_wire[19]);

    const gaps = [_]SackGapAckBlock{
        .{ .start = 1, .end = 2 },
        .{ .start = 4, .end = 5 },
    };
    const duplicates = [_]u32{ 9, 11 };
    const sack_wire = try encodeSackChunk(allocator, .{
        .cumulative_tsn_ack = 0x0000_0010,
        .advertised_receiver_window_credit = 65_536,
        .gap_ack_blocks = &gaps,
        .duplicate_tsns = &duplicates,
    });
    defer allocator.free(sack_wire);
    try std.testing.expectEqual(@as(usize, 32), sack_wire.len);

    const chunks = [_][]const u8{ data_wire, sack_wire };
    const packet = try encodePacket(allocator, 5000, 5001, 0x1122_3344, &chunks);
    defer allocator.free(packet);
    try validatePacket(packet);
    const header = try parseHeader(packet);
    try std.testing.expectEqual(@as(u16, 5000), header.source_port);
    try std.testing.expectEqual(@as(u16, 5001), header.destination_port);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), header.verification_tag);
    try std.testing.expectEqual(try computeChecksum(packet), header.checksum);

    var iterator = ChunkIterator.init(packet);
    const data_view = (try iterator.next()).?;
    const decoded_data = try decodeDataChunk(data_view);
    try std.testing.expectEqual(@as(u32, 0x0102_0304), decoded_data.tsn);
    try std.testing.expectEqual(@as(u16, 7), decoded_data.stream_id);
    try std.testing.expectEqual(@as(u16, 0x1234), decoded_data.stream_sequence);
    try std.testing.expectEqual(ppid_webrtc_binary, decoded_data.ppid);
    try std.testing.expectEqualSlices(u8, &user_data, decoded_data.user_data);
    try std.testing.expectEqual(
        data_flag_unordered | data_flag_begin | data_flag_end,
        decoded_data.flags,
    );

    const sack_view = (try iterator.next()).?;
    const decoded_sack = try decodeSackChunk(sack_view);
    try std.testing.expectEqual(@as(u32, 0x10), decoded_sack.cumulative_tsn_ack);
    try std.testing.expectEqual(@as(u32, 65_536), decoded_sack.advertised_receiver_window_credit);
    try std.testing.expectEqual(@as(u16, 2), decoded_sack.gap_ack_count);
    try std.testing.expectEqual(@as(u16, 2), decoded_sack.duplicate_tsn_count);
    try std.testing.expectEqual(gaps[0], try decoded_sack.gapAckBlock(0));
    try std.testing.expectEqual(gaps[1], try decoded_sack.gapAckBlock(1));
    try std.testing.expectEqual(@as(u32, 9), try decoded_sack.duplicateTsn(0));
    try std.testing.expectEqual(@as(u32, 11), try decoded_sack.duplicateTsn(1));
    try std.testing.expectError(error.InvalidSack, decoded_sack.gapAckBlock(2));
    try std.testing.expectError(error.InvalidSack, decoded_sack.duplicateTsn(2));
    try std.testing.expect((try iterator.next()) == null);
}

test "SCTP packet validation rejects corruption, truncation and bad chunks" {
    const allocator = std.testing.allocator;
    const data_wire = try encodeDataChunk(allocator, .{
        .tsn = 1,
        .stream_id = 1,
        .stream_sequence = 0,
        .ppid = ppid_webrtc_string,
        .user_data = "hi",
    });
    defer allocator.free(data_wire);
    const chunks = [_][]const u8{data_wire};
    const packet = try encodePacket(allocator, 1234, 4321, 7, &chunks);
    defer allocator.free(packet);
    try validatePacket(packet);

    const corrupted = try allocator.dupe(u8, packet);
    defer allocator.free(corrupted);
    corrupted[corrupted.len - 1] ^= 0x01;
    try std.testing.expectError(error.InvalidChecksum, validatePacket(corrupted));
    try std.testing.expectError(error.Truncated, validatePacket(packet[0..8]));
    try std.testing.expectError(error.ProtocolViolation, validatePacket(packet[0 .. packet.len - 1]));

    var bad_chunk: [8]u8 = @splat(0);
    bad_chunk[0] = chunk_type_data;
    std.mem.writeInt(u16, bad_chunk[2..4], 3, .big);
    const bad_chunks = [_][]const u8{bad_chunk[0..]};
    try std.testing.expectError(
        error.InvalidChunk,
        encodePacket(allocator, 1, 2, 3, &bad_chunks),
    );
    var malformed_packet: [common_header_length + 8]u8 = @splat(0);
    @memcpy(malformed_packet[common_header_length..], &bad_chunk);
    var iterator = ChunkIterator.init(&malformed_packet);
    try std.testing.expectError(error.InvalidChunk, iterator.next());
}

test "SCTP SACK validation rejects overlapping and malformed blocks" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.InvalidSack,
        encodeSackChunk(allocator, .{
            .cumulative_tsn_ack = 1,
            .advertised_receiver_window_credit = 1024,
            .gap_ack_blocks = &.{
                .{ .start = 3, .end = 4 },
                .{ .start = 4, .end = 6 },
            },
        }),
    );
    try std.testing.expectError(
        error.InvalidSack,
        encodeSackChunk(allocator, .{
            .cumulative_tsn_ack = 1,
            .advertised_receiver_window_credit = 1024,
            .gap_ack_blocks = &.{.{ .start = 5, .end = 4 }},
        }),
    );

    var chunk: [24]u8 = @splat(0);
    chunk[0] = chunk_type_sack;
    std.mem.writeInt(u16, chunk[2..4], 20, .big);
    std.mem.writeInt(u16, chunk[12..14], 2, .big);
    var packet: [common_header_length + 24]u8 = @splat(0);
    @memcpy(packet[common_header_length..], &chunk);
    var iterator = ChunkIterator.init(&packet);
    const view = (try iterator.next()).?;
    try std.testing.expectError(error.InvalidSack, decodeSackChunk(view));
}

test "SCTP chunk iterator enforces bounded chunk count" {
    var packet: [common_header_length + (max_chunks + 1) * 4]u8 = @splat(0);
    var offset: usize = common_header_length;
    while (offset < packet.len) : (offset += 4) {
        packet[offset] = chunk_type_sack;
        std.mem.writeInt(u16, packet[offset + 2 ..][0..2], 4, .big);
    }
    var iterator = ChunkIterator.init(&packet);
    var index: usize = 0;
    while (index < max_chunks) : (index += 1) {
        _ = try iterator.next();
    }
    try std.testing.expectError(error.TooManyChunks, iterator.next());
}

test "SCTP INIT parameters and COOKIE chunks round trip" {
    const allocator = std.testing.allocator;
    const cookie = "bounded-state-cookie";
    const extensions = [_]u8{ 0, 1 };
    const empty_parameter: [0]u8 = .{};
    const parameters = [_]InitParameter{
        .{ .param_type = param_state_cookie, .value = cookie },
        .{ .param_type = param_supported_extensions, .value = &extensions },
        .{ .param_type = param_forward_tsn_supported, .value = &empty_parameter },
    };
    const chunk_wire = try encodeInitChunk(allocator, .{
        .initiate_tag = 0x1122_3344,
        .advertised_receiver_window_credit = 65_536,
        .outbound_streams = 16,
        .inbound_streams = 8,
        .initial_tsn = 0x5566_7788,
        .parameters = &parameters,
    });
    defer allocator.free(chunk_wire);
    const packet_chunks = [_][]const u8{chunk_wire};
    const packet = try encodePacket(allocator, 5000, 5001, 0, &packet_chunks);
    defer allocator.free(packet);
    try validatePacket(packet);
    var packet_iterator = ChunkIterator.init(packet);
    const view = (try packet_iterator.next()).?;
    const decoded = try decodeInitChunk(view);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), decoded.initiate_tag);
    try std.testing.expectEqual(@as(u16, 16), decoded.outbound_streams);
    try std.testing.expectEqual(@as(u16, 8), decoded.inbound_streams);
    try std.testing.expectEqual(@as(u32, 0x5566_7788), decoded.initial_tsn);
    try std.testing.expectEqualStrings(
        cookie,
        (try findInitParameter(decoded.parameters, param_state_cookie)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        &extensions,
        (try findInitParameter(decoded.parameters, param_supported_extensions)).?,
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        (try findInitParameter(decoded.parameters, param_forward_tsn_supported)).?.len,
    );

    const echo_wire = try encodeCookieEchoChunk(allocator, cookie);
    defer allocator.free(echo_wire);
    const echo_chunks = [_][]const u8{echo_wire};
    const echo_packet = try encodePacket(
        allocator,
        5000,
        5001,
        0x0102_0304,
        &echo_chunks,
    );
    defer allocator.free(echo_packet);
    try validatePacket(echo_packet);
    var echo_iterator = ChunkIterator.init(echo_packet);
    const echo_view = (try echo_iterator.next()).?;
    try std.testing.expectEqualStrings(cookie, try decodeCookieEchoChunk(echo_view));

    const ack_wire = try encodeCookieAckChunk(allocator);
    defer allocator.free(ack_wire);
    const ack_chunks = [_][]const u8{ack_wire};
    const ack_packet = try encodePacket(
        allocator,
        5001,
        5000,
        0x1122_3344,
        &ack_chunks,
    );
    defer allocator.free(ack_packet);
    try validatePacket(ack_packet);
    var ack_iterator = ChunkIterator.init(ack_packet);
    try decodeCookieAckChunk((try ack_iterator.next()).?);

    var bad_chunk: [24]u8 = @splat(0);
    bad_chunk[0] = chunk_type_init;
    std.mem.writeInt(u16, bad_chunk[2..4], 24, .big);
    std.mem.writeInt(u16, bad_chunk[20..22], 3, .big);
    var bad_packet: [common_header_length + 24]u8 = @splat(0);
    @memcpy(bad_packet[common_header_length..], &bad_chunk);
    var bad_iterator = ChunkIterator.init(&bad_packet);
    try std.testing.expectError(
        error.InvalidParameter,
        decodeInitChunk((try bad_iterator.next()).?),
    );
}

test "SCTP association client and server complete INIT/COOKIE handshake" {
    const allocator = std.testing.allocator;
    var client = try Association.init(allocator, .{
        .role = .client,
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .local_initial_tsn = 100,
        .outbound_streams = 16,
        .inbound_streams = 8,
        .advertised_receiver_window_credit = 65_536,
    });
    defer client.deinit();
    var server = try Association.init(allocator, .{
        .role = .server,
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .local_initial_tsn = 200,
        .outbound_streams = 32,
        .inbound_streams = 24,
        .advertised_receiver_window_credit = 32_768,
    });
    defer server.deinit();

    var server_start = try server.start();
    defer server_start.deinit(allocator);
    try std.testing.expect(server_start.datagram == null);
    try std.testing.expectEqual(AssociationState.server_wait_init, server.state);

    var client_init = try client.start();
    defer client_init.deinit(allocator);
    try std.testing.expectEqual(AssociationState.client_wait_init_ack, client.state);
    const init_header = try parseHeader(client_init.datagram.?);
    try std.testing.expectEqual(@as(u32, 0), init_header.verification_tag);
    try std.testing.expectEqual(@as(u16, 5000), init_header.source_port);
    try std.testing.expectEqual(@as(u16, 5001), init_header.destination_port);

    var server_init_ack = try server.handlePacket(
        allocator,
        client_init.datagram.?,
    );
    defer server_init_ack.deinit(allocator);
    try std.testing.expectEqual(AssociationState.server_wait_cookie_echo, server.state);
    const ack_header = try parseHeader(server_init_ack.datagram.?);
    try std.testing.expectEqual(@as(u32, 0x1111_1111), ack_header.verification_tag);
    try std.testing.expectEqual(@as(u16, 5001), ack_header.source_port);
    var ack_iterator = ChunkIterator.init(server_init_ack.datagram.?);
    const ack_view = (try ack_iterator.next()).?;
    try std.testing.expectEqual(chunk_type_init_ack, ack_view.chunk_type);
    const decoded_ack = try decodeInitChunk(ack_view);
    try std.testing.expectEqual(@as(u32, 0x2222_2222), decoded_ack.initiate_tag);
    try std.testing.expectEqual(@as(u16, 32), decoded_ack.outbound_streams);
    try std.testing.expectEqual(@as(u16, 24), decoded_ack.inbound_streams);
    const cookie = (try findInitParameter(
        decoded_ack.parameters,
        param_state_cookie,
    )).?;
    try std.testing.expectEqual(@as(usize, 24), cookie.len);

    var client_cookie_echo = try client.handlePacket(
        allocator,
        server_init_ack.datagram.?,
    );
    defer client_cookie_echo.deinit(allocator);
    try std.testing.expectEqual(AssociationState.client_wait_cookie_ack, client.state);
    const echo_header = try parseHeader(client_cookie_echo.datagram.?);
    try std.testing.expectEqual(@as(u32, 0x2222_2222), echo_header.verification_tag);
    var echo_iterator = ChunkIterator.init(client_cookie_echo.datagram.?);
    const echo_view = (try echo_iterator.next()).?;
    try std.testing.expectEqual(chunk_type_cookie_echo, echo_view.chunk_type);
    try std.testing.expectEqualSlices(
        u8,
        cookie,
        try decodeCookieEchoChunk(echo_view),
    );

    var server_cookie_ack = try server.handlePacket(
        allocator,
        client_cookie_echo.datagram.?,
    );
    defer server_cookie_ack.deinit(allocator);
    try std.testing.expect(server_cookie_ack.completed);
    try std.testing.expectEqual(AssociationState.established, server.state);
    const cookie_ack_header = try parseHeader(server_cookie_ack.datagram.?);
    try std.testing.expectEqual(@as(u32, 0x1111_1111), cookie_ack_header.verification_tag);

    var client_done = try client.handlePacket(
        allocator,
        server_cookie_ack.datagram.?,
    );
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.completed);
    try std.testing.expect(client_done.datagram == null);
    try std.testing.expectEqual(AssociationState.established, client.state);
    try std.testing.expectEqual(@as(u32, 0x2222_2222), client.remote_verification_tag);
    try std.testing.expectEqual(@as(u32, 200), client.remote_initial_tsn);
    try std.testing.expectEqual(@as(u16, 32), client.remote_outbound_streams);
    try std.testing.expectEqual(@as(u16, 24), client.remote_inbound_streams);
    try std.testing.expectEqual(@as(u32, 0x1111_1111), server.remote_verification_tag);
    try std.testing.expectEqual(@as(u32, 100), server.remote_initial_tsn);
    try std.testing.expectEqual(@as(u16, 16), server.remote_outbound_streams);
    try std.testing.expectEqual(@as(u16, 8), server.remote_inbound_streams);
}

test "SCTP association rejects bad verification tags, cookies and missing cookies" {
    const allocator = std.testing.allocator;
    const client_config: AssociationConfig = .{
        .role = .client,
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .local_initial_tsn = 100,
    };
    const server_config: AssociationConfig = .{
        .role = .server,
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .local_initial_tsn = 200,
    };

    var client = try Association.init(allocator, client_config);
    defer client.deinit();
    var server = try Association.init(allocator, server_config);
    defer server.deinit();
    _ = try server.start();
    var client_init = try client.start();
    defer client_init.deinit(allocator);
    var server_ack = try server.handlePacket(allocator, client_init.datagram.?);
    defer server_ack.deinit(allocator);

    const bad_vtag_packet = try allocator.dupe(u8, server_ack.datagram.?);
    defer allocator.free(bad_vtag_packet);
    std.mem.writeInt(u32, bad_vtag_packet[4..8], 0xdead_beef, .big);
    const checksum = try computeChecksum(bad_vtag_packet);
    std.mem.writeInt(u32, bad_vtag_packet[8..12], checksum, .little);
    try std.testing.expectError(
        error.InvalidVerificationTag,
        client.handlePacket(allocator, bad_vtag_packet),
    );

    const wrong_cookie = try encodeCookieEchoChunk(allocator, "wrong-cookie");
    defer allocator.free(wrong_cookie);
    const wrong_chunks = [_][]const u8{wrong_cookie};
    const wrong_cookie_packet = try encodePacket(
        allocator,
        5000,
        5001,
        0x2222_2222,
        &wrong_chunks,
    );
    defer allocator.free(wrong_cookie_packet);
    try std.testing.expectError(
        error.InvalidStateCookie,
        server.handlePacket(allocator, wrong_cookie_packet),
    );

    var fresh_client = try Association.init(allocator, client_config);
    defer fresh_client.deinit();
    var fresh_init = try fresh_client.start();
    defer fresh_init.deinit(allocator);
    const missing_cookie_ack = try encodeInitAckChunk(allocator, .{
        .initiate_tag = 0x2222_2222,
        .advertised_receiver_window_credit = 65_536,
        .outbound_streams = 32,
        .inbound_streams = 24,
        .initial_tsn = 200,
    });
    defer allocator.free(missing_cookie_ack);
    const missing_chunks = [_][]const u8{missing_cookie_ack};
    const missing_cookie_packet = try encodePacket(
        allocator,
        5001,
        5000,
        0x1111_1111,
        &missing_chunks,
    );
    defer allocator.free(missing_cookie_packet);
    try std.testing.expectError(
        error.MissingStateCookie,
        fresh_client.handlePacket(allocator, missing_cookie_packet),
    );
}

test "SCTP RE-CONFIG parameters round trip and validate combinations" {
    const allocator = std.testing.allocator;
    const streams = [_]u16{ 0, 3 };
    const parameters = [_]ReconfigParameter{
        .{ .response = .{
            .response_sequence = 10,
            .result = .success_performed,
        } },
        .{ .outgoing_ssn_reset = .{
            .request_sequence = 11,
            .response_sequence = 10,
            .sender_last_tsn = 99,
            .streams = &streams,
        } },
    };
    const chunk = try encodeReconfigChunk(allocator, .{
        .parameters = &parameters,
    });
    defer allocator.free(chunk);
    const packet_chunks = [_][]const u8{chunk};
    const packet = try encodePacket(allocator, 5000, 5001, 0x1234_5678, &packet_chunks);
    defer allocator.free(packet);
    try validatePacket(packet);
    var iterator = ChunkIterator.init(packet);
    const view = (try iterator.next()).?;
    try std.testing.expectEqual(chunk_type_reconfig, view.chunk_type);
    const decoded = try decodeReconfigChunk(view);
    try std.testing.expectEqual(@as(usize, 2), decoded.parameter_count);
    const decoded_parameters = decoded.slice();
    try std.testing.expect(decoded_parameters[0] == .response);
    try std.testing.expectEqual(
        @as(u32, 10),
        decoded_parameters[0].response.response_sequence,
    );
    try std.testing.expectEqual(
        ReconfigResult.success_performed,
        decoded_parameters[0].response.result,
    );
    try std.testing.expect(decoded_parameters[1] == .outgoing_ssn_reset);
    const outgoing = decoded_parameters[1].outgoing_ssn_reset;
    try std.testing.expectEqual(@as(u32, 11), outgoing.request_sequence);
    try std.testing.expectEqual(@as(u32, 10), outgoing.response_sequence);
    try std.testing.expectEqual(@as(u32, 99), outgoing.sender_last_tsn);
    try std.testing.expectEqual(@as(usize, 2), outgoing.streams.count());
    try std.testing.expectEqual(@as(u16, 0), try outgoing.streams.at(0));
    try std.testing.expectEqual(@as(u16, 3), try outgoing.streams.at(1));

    const add_outgoing = [_]ReconfigParameter{.{
        .add_outgoing_streams = .{
            .request_sequence = 12,
            .number_of_new_streams = 4,
        },
    }};
    const add_chunk = try encodeReconfigChunk(allocator, .{
        .parameters = &add_outgoing,
    });
    defer allocator.free(add_chunk);
    const add_packet_chunks = [_][]const u8{add_chunk};
    const add_packet = try encodePacket(
        allocator,
        1,
        2,
        3,
        &add_packet_chunks,
    );
    defer allocator.free(add_packet);
    var add_iterator = ChunkIterator.init(add_packet);
    const add_decoded = try decodeReconfigChunk((try add_iterator.next()).?);
    try std.testing.expect(add_decoded.slice()[0] == .add_outgoing_streams);
    try std.testing.expectEqual(
        @as(u16, 4),
        add_decoded.slice()[0].add_outgoing_streams.number_of_new_streams,
    );

    const incoming_reset = [_]ReconfigParameter{.{
        .incoming_ssn_reset = .{
            .request_sequence = 14,
            .streams = &streams,
        },
    }};
    const incoming_chunk = try encodeReconfigChunk(allocator, .{
        .parameters = &incoming_reset,
    });
    defer allocator.free(incoming_chunk);
    const incoming_packet_chunks = [_][]const u8{incoming_chunk};
    const incoming_packet = try encodePacket(
        allocator,
        1,
        2,
        3,
        &incoming_packet_chunks,
    );
    defer allocator.free(incoming_packet);
    var incoming_iterator = ChunkIterator.init(incoming_packet);
    const incoming_decoded = try decodeReconfigChunk(
        (try incoming_iterator.next()).?,
    );
    try std.testing.expect(incoming_decoded.slice()[0] == .incoming_ssn_reset);
    try std.testing.expectEqual(
        @as(usize, 2),
        incoming_decoded.slice()[0].incoming_ssn_reset.streams.count(),
    );
    try std.testing.expectEqual(
        @as(u16, 3),
        try incoming_decoded.slice()[0].incoming_ssn_reset.streams.at(1),
    );

    const add_both = [_]ReconfigParameter{
        .{ .add_outgoing_streams = .{
            .request_sequence = 15,
            .number_of_new_streams = 2,
        } },
        .{ .add_incoming_streams = .{
            .request_sequence = 16,
            .number_of_new_streams = 5,
        } },
    };
    const add_both_chunk = try encodeReconfigChunk(allocator, .{
        .parameters = &add_both,
    });
    defer allocator.free(add_both_chunk);
    const add_both_chunks = [_][]const u8{add_both_chunk};
    const add_both_packet = try encodePacket(
        allocator,
        1,
        2,
        3,
        &add_both_chunks,
    );
    defer allocator.free(add_both_packet);
    var add_both_iterator = ChunkIterator.init(add_both_packet);
    const add_both_decoded = try decodeReconfigChunk(
        (try add_both_iterator.next()).?,
    );
    try std.testing.expectEqual(@as(usize, 2), add_both_decoded.parameter_count);
    try std.testing.expect(
        add_both_decoded.slice()[0] == .add_outgoing_streams and
            add_both_decoded.slice()[1] == .add_incoming_streams,
    );

    const next_tsns = ReconfigNextTsns{
        .sender_next_tsn = 100,
        .receiver_next_tsn = 200,
    };
    const response_parameters = [_]ReconfigParameter{.{
        .response = .{
            .response_sequence = 13,
            .result = .success_nothing_to_do,
            .next_tsns = next_tsns,
        },
    }};
    const response_chunk = try encodeReconfigChunk(allocator, .{
        .parameters = &response_parameters,
    });
    defer allocator.free(response_chunk);
    const response_packet_chunks = [_][]const u8{response_chunk};
    const response_packet = try encodePacket(
        allocator,
        1,
        2,
        3,
        &response_packet_chunks,
    );
    defer allocator.free(response_packet);
    var response_iterator = ChunkIterator.init(response_packet);
    const response_decoded = try decodeReconfigChunk(
        (try response_iterator.next()).?,
    );
    try std.testing.expectEqual(
        @as(u32, 100),
        response_decoded.slice()[0].response.next_tsns.?.sender_next_tsn,
    );
    try std.testing.expectEqual(
        @as(u32, 200),
        response_decoded.slice()[0].response.next_tsns.?.receiver_next_tsn,
    );
}

test "SCTP RE-CONFIG rejects unsupported parameters and combinations" {
    const allocator = std.testing.allocator;
    const invalid_parameters = [_]ReconfigParameter{
        .{ .incoming_ssn_reset = .{ .request_sequence = 1 } },
        .{ .outgoing_ssn_reset = .{
            .request_sequence = 2,
            .response_sequence = 1,
            .sender_last_tsn = 3,
        } },
    };
    try std.testing.expectError(
        error.InvalidReconfig,
        encodeReconfigChunk(allocator, .{ .parameters = &invalid_parameters }),
    );

    var unknown_parameter_chunk: [8]u8 = @splat(0);
    unknown_parameter_chunk[0] = chunk_type_reconfig;
    std.mem.writeInt(u16, unknown_parameter_chunk[2..4], 8, .big);
    std.mem.writeInt(u16, unknown_parameter_chunk[4..6], 99, .big);
    std.mem.writeInt(u16, unknown_parameter_chunk[6..8], 4, .big);
    const chunks = [_][]const u8{unknown_parameter_chunk[0..]};
    const packet = try encodePacket(allocator, 1, 2, 3, &chunks);
    defer allocator.free(packet);
    var iterator = ChunkIterator.init(packet);
    try std.testing.expectError(
        error.UnsupportedReconfigParameter,
        decodeReconfigChunk((try iterator.next()).?),
    );
}
