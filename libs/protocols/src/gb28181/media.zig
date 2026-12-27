//! Sans-I/O GB/T 28181 RTP/MPEG-PS media path.
//!
//! The parser is intentionally structural: MPEG-PS pack/system/PES headers and
//! RTP ordering are decoded, while H.264 Annex B payloads are validated and
//! forwarded opaquely without decoding or transcoding.

const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const rtp = @import("rivulet_rtp");

pub const ps_clock_rate: u32 = 90_000;
pub const default_rtp_payload_type: u7 = 96;
pub const default_max_buffer_bytes: usize = 1_048_576;
pub const default_max_pes_packet_bytes: usize = 524_288;
pub const default_max_control_bytes: usize = 67_584;
pub const default_max_reorder_packets: usize = 64;
pub const default_max_reorder_bytes: usize = 524_288;
pub const default_max_access_unit_bytes: usize = 4 * 1_048_576;
pub const max_access_unit_bytes_limit: usize = 16 * 1_048_576;
const max_reorder_packets_limit: usize = 4_096;
const max_reorder_bytes_limit: usize = 64 * 1_048_576;

pub const PsError = error{
    InvalidConfiguration,
    ProtocolViolation,
    Truncated,
    BufferTooLarge,
    PacketTooLarge,
    HeaderTooLarge,
    InvalidPackHeader,
    InvalidPesHeader,
};

pub const Error = PsError || std.mem.Allocator.Error;

pub const DemuxConfig = struct {
    max_buffer_bytes: usize = default_max_buffer_bytes,
    max_pes_packet_bytes: usize = default_max_pes_packet_bytes,
    max_control_bytes: usize = default_max_control_bytes,

    pub fn validate(self: *const DemuxConfig) PsError!void {
        if (self.max_buffer_bytes < 16 or
            self.max_pes_packet_bytes < 7 or
            self.max_control_bytes < 6 or
            self.max_pes_packet_bytes > self.max_buffer_bytes or
            self.max_control_bytes > self.max_buffer_bytes)
        {
            return error.InvalidConfiguration;
        }
    }
};

pub const PsStats = struct {
    bytes_in: u64 = 0,
    bytes_consumed: u64 = 0,
    resync_bytes: u64 = 0,
    pack_headers: u64 = 0,
    mpeg1_pack_headers: u64 = 0,
    mpeg2_pack_headers: u64 = 0,
    system_headers: u64 = 0,
    program_stream_maps: u64 = 0,
    padding_packets: u64 = 0,
    private_stream_2_packets: u64 = 0,
    program_end_codes: u64 = 0,
    pes_packets: u64 = 0,
    video_pes_packets: u64 = 0,
    audio_pes_packets: u64 = 0,
    private_pes_packets: u64 = 0,
    zero_length_pes_packets: u64 = 0,
};

pub const DemuxedPes = struct {
    stream_id: u8,
    pts: ?u64 = null,
    dts: ?u64 = null,
    payload: []u8,

    pub fn deinit(self: *DemuxedPes, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }

    pub fn isVideo(self: *const DemuxedPes) bool {
        return isVideoStreamId(self.stream_id);
    }

    pub fn isAudio(self: *const DemuxedPes) bool {
        return isAudioStreamId(self.stream_id);
    }

    pub fn isPrivate(self: *const DemuxedPes) bool {
        return self.stream_id == 0xbd;
    }
};

const ParsedPesHeader = struct {
    payload_start: usize,
    pts: ?u64 = null,
    dts: ?u64 = null,
};

pub const PsDemuxer = struct {
    allocator: std.mem.Allocator,
    config: DemuxConfig,
    buffer: std.ArrayListUnmanaged(u8) = .empty,
    head: usize = 0,
    stats: PsStats = .{},

    pub fn init(allocator: std.mem.Allocator, config: DemuxConfig) PsError!PsDemuxer {
        try config.validate();
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *PsDemuxer) void {
        self.buffer.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn reset(self: *PsDemuxer) void {
        self.buffer.clearRetainingCapacity();
        self.head = 0;
    }

    pub fn availableBytes(self: *const PsDemuxer) usize {
        return self.buffer.items.len - self.head;
    }

    pub fn finish(self: *const PsDemuxer) PsError!void {
        if (self.availableBytes() != 0) return error.Truncated;
    }

    /// Appends bytes and emits every complete PES packet. On error, pending
    /// input is cleared so the next call can resynchronize; items already
    /// appended to `out` remain owned by the caller.
    pub fn push(
        self: *PsDemuxer,
        bytes: []const u8,
        out: *std.ArrayListUnmanaged(DemuxedPes),
    ) Error!usize {
        errdefer self.reset();
        try self.appendInput(bytes);
        const initial_out = out.items.len;

        while (true) {
            const pending = self.pendingInput();
            if (pending.len == 0) break;
            if (!startsWithPsStartCode(pending)) {
                if (pending.len < 4) break;
                if (findPsStartCode(pending, 0)) |index| {
                    if (index == 0) return error.ProtocolViolation;
                    self.dropToResync(index);
                    continue;
                }
                self.dropToResync(pending.len -| 3);
                break;
            }

            const stream_id = pending[3];
            switch (stream_id) {
                0xba => {
                    const size = try parsePackHeaderSize(
                        pending,
                        self.config.max_control_bytes,
                    );
                    if (size == null) break;
                    const consumed = size.?;
                    if (pending[4] & 0xf0 == 0x20) {
                        self.stats.mpeg1_pack_headers += 1;
                    } else {
                        self.stats.mpeg2_pack_headers += 1;
                    }
                    self.stats.pack_headers += 1;
                    self.consume(consumed);
                },
                0xbb => {
                    const consumed = try consumeControlPacket(
                        pending,
                        self.config.max_control_bytes,
                    );
                    if (consumed == null) break;
                    self.stats.system_headers += 1;
                    self.consume(consumed.?);
                },
                0xbc => {
                    const consumed = try consumeControlPacket(
                        pending,
                        self.config.max_control_bytes,
                    );
                    if (consumed == null) break;
                    self.stats.program_stream_maps += 1;
                    self.consume(consumed.?);
                },
                0xbe => {
                    const consumed = try consumeControlPacket(
                        pending,
                        self.config.max_control_bytes,
                    );
                    if (consumed == null) break;
                    self.stats.padding_packets += 1;
                    self.consume(consumed.?);
                },
                0xbf => {
                    const consumed = try consumeControlPacket(
                        pending,
                        self.config.max_control_bytes,
                    );
                    if (consumed == null) break;
                    self.stats.private_stream_2_packets += 1;
                    self.consume(consumed.?);
                },
                0xb9 => {
                    self.stats.program_end_codes += 1;
                    self.consume(4);
                },
                0xbd => {
                    if (!try self.consumePes(pending, out)) break;
                },
                else => {
                    if (isAudioStreamId(stream_id) or
                        isVideoStreamId(stream_id))
                    {
                        if (!try self.consumePes(pending, out)) break;
                    } else {
                        return error.ProtocolViolation;
                    }
                },
            }
        }
        return out.items.len - initial_out;
    }

    fn appendInput(self: *PsDemuxer, bytes: []const u8) Error!void {
        const pending_len = self.availableBytes();
        if (bytes.len > self.config.max_buffer_bytes -| pending_len) {
            return error.BufferTooLarge;
        }
        if (bytes.len == 0) return;
        if (self.head != 0 and
            self.buffer.capacity - self.buffer.items.len < bytes.len)
        {
            self.compact();
        }
        try self.buffer.appendSlice(self.allocator, bytes);
        self.stats.bytes_in += bytes.len;
    }

    fn consumePes(
        self: *PsDemuxer,
        pending: []const u8,
        out: *std.ArrayListUnmanaged(DemuxedPes),
    ) Error!bool {
        if (pending.len < 6) return false;
        const stream_id = pending[3];
        const packet_length = readU16(pending[4..6]);
        var total: usize = undefined;
        var header: ParsedPesHeader = undefined;

        if (packet_length != 0) {
            total = 6 + @as(usize, packet_length);
            if (total > self.config.max_pes_packet_bytes) {
                return error.PacketTooLarge;
            }
            if (pending.len < total) return false;
            header = (try parsePesHeader(pending[0..total], total)) orelse
                return error.InvalidPesHeader;
        } else {
            if (!isVideoStreamId(stream_id)) return error.InvalidPesHeader;
            header = (try parsePesHeader(pending, null)) orelse return false;
            const boundary = findPsStartCode(pending, header.payload_start);
            if (boundary) |index| {
                total = index;
            } else {
                if (pending.len > self.config.max_pes_packet_bytes) {
                    return error.PacketTooLarge;
                }
                return false;
            }
        }

        const payload = pending[header.payload_start..total];
        if (payload.len > self.config.max_pes_packet_bytes) {
            return error.PacketTooLarge;
        }
        const owned = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(owned);
        try out.append(self.allocator, .{
            .stream_id = stream_id,
            .pts = header.pts,
            .dts = header.dts,
            .payload = owned,
        });

        self.consume(total);
        self.stats.pes_packets += 1;
        if (packet_length == 0) self.stats.zero_length_pes_packets += 1;
        if (isVideoStreamId(stream_id)) {
            self.stats.video_pes_packets += 1;
        } else if (isAudioStreamId(stream_id)) {
            self.stats.audio_pes_packets += 1;
        } else {
            self.stats.private_pes_packets += 1;
        }
        return true;
    }

    fn consume(self: *PsDemuxer, count: usize) void {
        self.head += count;
        self.stats.bytes_consumed += count;
        if (self.head == self.buffer.items.len) {
            self.buffer.clearRetainingCapacity();
            self.head = 0;
        }
    }

    fn dropToResync(self: *PsDemuxer, count: usize) void {
        if (count == 0) return;
        self.head += count;
        self.stats.resync_bytes += count;
        if (self.head == self.buffer.items.len) {
            self.buffer.clearRetainingCapacity();
            self.head = 0;
        }
    }

    fn pendingInput(self: *const PsDemuxer) []const u8 {
        return self.buffer.items[self.head..];
    }

    fn compact(self: *PsDemuxer) void {
        const pending_len = self.availableBytes();
        if (pending_len != 0) {
            std.mem.copyForwards(
                u8,
                self.buffer.items[0..pending_len],
                self.buffer.items[self.head..],
            );
        }
        self.buffer.shrinkRetainingCapacity(pending_len);
        self.head = 0;
    }
};

fn consumeControlPacket(pending: []const u8, limit: usize) Error!?usize {
    if (pending.len < 6) return null;
    const length = readU16(pending[4..6]);
    const total = 6 + @as(usize, length);
    if (total > limit) return error.HeaderTooLarge;
    if (pending.len < total) return null;
    return total;
}

fn parsePackHeaderSize(pending: []const u8, limit: usize) PsError!?usize {
    if (pending.len < 5) return null;
    const flags = pending[4];
    if ((flags & 0xc0) == 0x40) {
        if (pending.len < 14) return null;
        const size = 14 + @as(usize, pending[13] & 0x07);
        if (size > limit) return error.HeaderTooLarge;
        return size;
    }
    if ((flags & 0xf0) == 0x20) {
        if (limit < 12) return error.HeaderTooLarge;
        if (pending.len < 12) return null;
        return 12;
    }
    return error.InvalidPackHeader;
}

fn parsePesHeader(pending: []const u8, packet_total: ?usize) PsError!?ParsedPesHeader {
    const input = if (packet_total) |total| pending[0..total] else pending;
    if (input.len <= 6) {
        if (packet_total != null) return error.InvalidPesHeader;
        return null;
    }
    if ((input[6] & 0xc0) == 0x80) {
        return parseMpeg2PesHeader(input, packet_total);
    }
    return parseMpeg1PesHeader(input, packet_total);
}

fn parseMpeg2PesHeader(
    input: []const u8,
    packet_total: ?usize,
) PsError!?ParsedPesHeader {
    if (input.len < 9) {
        if (packet_total != null) return error.InvalidPesHeader;
        return null;
    }
    const pts_dts_flags = (input[7] >> 6) & 0x03;
    const header_data_length: usize = input[8];
    const payload_start = 9 + header_data_length;
    if (payload_start > input.len) {
        if (packet_total != null) return error.InvalidPesHeader;
        return null;
    }
    var pts: ?u64 = null;
    var dts: ?u64 = null;
    switch (pts_dts_flags) {
        0 => {},
        1 => return error.InvalidPesHeader,
        2 => {
            if (header_data_length < 5) return error.InvalidPesHeader;
            pts = try decodeTimestamp(input[9..14], 0x20);
        },
        3 => {
            if (header_data_length < 10) return error.InvalidPesHeader;
            pts = try decodeTimestamp(input[9..14], 0x30);
            dts = try decodeTimestamp(input[14..19], 0x10);
        },
        else => unreachable,
    }
    return .{
        .payload_start = payload_start,
        .pts = pts,
        .dts = dts,
    };
}

fn parseMpeg1PesHeader(
    input: []const u8,
    packet_total: ?usize,
) PsError!?ParsedPesHeader {
    var cursor: usize = 6;
    var stuffing: usize = 0;
    while (true) {
        if (cursor >= input.len) {
            if (packet_total != null) return error.InvalidPesHeader;
            return null;
        }
        if (input[cursor] != 0xff) break;
        stuffing += 1;
        if (stuffing > 16) return error.InvalidPesHeader;
        cursor += 1;
    }
    const control = input[cursor];
    if (control == 0x0f) {
        return .{ .payload_start = cursor + 1 };
    }
    if ((control & 0xf0) == 0x20) {
        return parseMpeg1Timestamp(input, packet_total, cursor, 0x20);
    }
    if ((control & 0xf0) == 0x30) {
        return parseMpeg1PtsDts(input, packet_total, cursor);
    }
    return error.InvalidPesHeader;
}

fn parseMpeg1Timestamp(
    input: []const u8,
    packet_total: ?usize,
    cursor: usize,
    prefix: u8,
) PsError!?ParsedPesHeader {
    if (input.len < cursor + 5) {
        if (packet_total != null) return error.InvalidPesHeader;
        return null;
    }
    return .{
        .payload_start = cursor + 5,
        .pts = try decodeTimestamp(input[cursor..][0..5], prefix),
    };
}

fn parseMpeg1PtsDts(
    input: []const u8,
    packet_total: ?usize,
    cursor: usize,
) PsError!?ParsedPesHeader {
    if (input.len < cursor + 10) {
        if (packet_total != null) return error.InvalidPesHeader;
        return null;
    }
    return .{
        .payload_start = cursor + 10,
        .pts = try decodeTimestamp(input[cursor..][0..5], 0x30),
        .dts = try decodeTimestamp(input[cursor + 5 ..][0..5], 0x10),
    };
}

fn decodeTimestamp(bytes: []const u8, prefix: u8) PsError!u64 {
    if (bytes.len < 5) return error.InvalidPesHeader;
    if ((bytes[0] & 0xf0) != prefix or
        (bytes[0] & 0x01) == 0 or
        (bytes[2] & 0x01) == 0 or
        (bytes[4] & 0x01) == 0)
    {
        return error.InvalidPesHeader;
    }
    return (@as(u64, bytes[0] & 0x0e) << 29) |
        (@as(u64, bytes[1]) << 22) |
        (@as(u64, bytes[2] & 0xfe) << 14) |
        (@as(u64, bytes[3]) << 7) |
        @as(u64, bytes[4] >> 1);
}

fn readU16(bytes: []const u8) u16 {
    return (@as(u16, bytes[0]) << 8) | @as(u16, bytes[1]);
}

fn isPsStartId(stream_id: u8) bool {
    return stream_id >= 0xb9 and stream_id <= 0xef;
}

fn startsWithPsStartCode(input: []const u8) bool {
    return input.len >= 4 and
        input[0] == 0 and
        input[1] == 0 and
        input[2] == 1 and
        isPsStartId(input[3]);
}

fn findPsStartCode(input: []const u8, start: usize) ?usize {
    if (input.len < 4 or start > input.len - 4) return null;
    var index = start;
    while (index + 4 <= input.len) : (index += 1) {
        if (input[index] == 0 and
            input[index + 1] == 0 and
            input[index + 2] == 1 and
            isPsStartId(input[index + 3]))
        {
            return index;
        }
    }
    return null;
}

fn isVideoStreamId(stream_id: u8) bool {
    return stream_id >= 0xe0 and stream_id <= 0xef;
}

fn isAudioStreamId(stream_id: u8) bool {
    return stream_id >= 0xc0 and stream_id <= 0xdf;
}

pub const RtpReceiverConfig = struct {
    payload_type: ?u7 = default_rtp_payload_type,
    max_reorder_packets: usize = default_max_reorder_packets,
    max_reorder_bytes: usize = default_max_reorder_bytes,
    demux: DemuxConfig = .{},

    pub fn validate(self: *const RtpReceiverConfig) PsError!void {
        try self.demux.validate();
        if (self.max_reorder_packets == 0 or
            self.max_reorder_packets > max_reorder_packets_limit or
            self.max_reorder_bytes < 64 or
            self.max_reorder_bytes > max_reorder_bytes_limit)
        {
            return error.InvalidConfiguration;
        }
    }
};

pub const RtpReceiverStats = struct {
    datagrams: u64 = 0,
    delivered_packets: u64 = 0,
    delivered_bytes: u64 = 0,
    reordered_packets: u64 = 0,
    duplicate_packets: u64 = 0,
    stale_packets: u64 = 0,
    payload_type_mismatches: u64 = 0,
    ssrc_changes: u64 = 0,
    gap_resyncs: u64 = 0,
    reorder_dropped_packets: u64 = 0,
    reorder_dropped_bytes: u64 = 0,
    rtp_errors: u64 = 0,
    ps_errors: u64 = 0,
};

pub const ReceivedPes = struct {
    pes: DemuxedPes,
    rtp_timestamp: u32,
    rtp_marker: bool,

    pub fn deinit(self: *ReceivedPes, allocator: std.mem.Allocator) void {
        self.pes.deinit(allocator);
        self.* = undefined;
    }
};

const BufferedRtp = struct {
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: []u8,
};

pub const RtpReceiver = struct {
    allocator: std.mem.Allocator,
    config: RtpReceiverConfig,
    demuxer: PsDemuxer,
    expected_ssrc: ?u32 = null,
    expected_sequence: ?u16 = null,
    last_delivered_timestamp: ?u32 = null,
    reorder: std.ArrayListUnmanaged(BufferedRtp) = .empty,
    reorder_bytes: usize = 0,
    stats: RtpReceiverStats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        config: RtpReceiverConfig,
    ) (PsError || std.mem.Allocator.Error)!RtpReceiver {
        try config.validate();
        return .{
            .allocator = allocator,
            .config = config,
            .demuxer = try PsDemuxer.init(allocator, config.demux),
        };
    }

    pub fn deinit(self: *RtpReceiver) void {
        self.clearReorder();
        self.reorder.deinit(self.allocator);
        self.demuxer.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *RtpReceiver) void {
        self.clearReorder();
        self.expected_ssrc = null;
        self.expected_sequence = null;
        self.last_delivered_timestamp = null;
        self.demuxer.reset();
    }

    pub fn handleDatagram(
        self: *RtpReceiver,
        datagram: []const u8,
        out: *std.ArrayListUnmanaged(ReceivedPes),
    ) (PsError || rtp.RtpError || std.mem.Allocator.Error)!usize {
        self.stats.datagrams += 1;
        errdefer self.reset();
        const packet = rtp.parse(datagram) catch |err| {
            self.stats.rtp_errors += 1;
            return err;
        };
        if (self.config.payload_type) |expected_type| {
            if (packet.payload_type != expected_type) {
                self.stats.payload_type_mismatches += 1;
                return 0;
            }
        }

        if (self.expected_ssrc) |ssrc| {
            if (ssrc != packet.ssrc) {
                self.clearReorder();
                self.demuxer.reset();
                self.stats.ssrc_changes += 1;
                self.expected_ssrc = packet.ssrc;
                self.expected_sequence = packet.sequence;
                self.last_delivered_timestamp = null;
            }
        } else {
            self.expected_ssrc = packet.ssrc;
            self.expected_sequence = packet.sequence;
        }

        const initial_out = out.items.len;
        const expected = self.expected_sequence.?;
        const delta = packet.sequence -% expected;

        if (delta == 0) {
            try self.deliverPayload(
                packet.payload,
                packet.timestamp,
                packet.marker,
                out,
            );
            self.expected_sequence = expected +% 1;
            try self.drainReorder(out);
            return out.items.len - initial_out;
        }
        if (delta >= 0x8000) {
            self.stats.stale_packets += 1;
            return 0;
        }
        if (findBuffered(self, packet.sequence) != null) {
            self.stats.duplicate_packets += 1;
            return 0;
        }

        const deadline = self.reorder.items.len >= self.config.max_reorder_packets or
            packet.payload.len > self.config.max_reorder_bytes -| self.reorder_bytes;
        const timestamp_changed = if (self.last_delivered_timestamp) |last_timestamp|
            packet.timestamp != last_timestamp
        else
            false;

        if (deadline or timestamp_changed) {
            self.gapResync();
            try self.deliverPayload(
                packet.payload,
                packet.timestamp,
                packet.marker,
                out,
            );
            self.expected_sequence = packet.sequence +% 1;
            return out.items.len - initial_out;
        }

        const owned = try self.allocator.dupe(u8, packet.payload);
        errdefer self.allocator.free(owned);
        try self.reorder.append(self.allocator, .{
            .sequence = packet.sequence,
            .timestamp = packet.timestamp,
            .marker = packet.marker,
            .payload = owned,
        });
        self.reorder_bytes += owned.len;
        self.stats.reordered_packets += 1;
        return 0;
    }

    fn drainReorder(
        self: *RtpReceiver,
        out: *std.ArrayListUnmanaged(ReceivedPes),
    ) (PsError || std.mem.Allocator.Error)!void {
        while (true) {
            const expected = self.expected_sequence.?;
            const index = findBuffered(self, expected) orelse break;
            const buffered = self.reorder.orderedRemove(index);
            self.reorder_bytes -= buffered.payload.len;
            defer self.allocator.free(buffered.payload);
            try self.deliverPayload(
                buffered.payload,
                buffered.timestamp,
                buffered.marker,
                out,
            );
            self.expected_sequence = expected +% 1;
        }
    }

    fn deliverPayload(
        self: *RtpReceiver,
        payload: []const u8,
        timestamp: u32,
        marker: bool,
        out: *std.ArrayListUnmanaged(ReceivedPes),
    ) (PsError || std.mem.Allocator.Error)!void {
        var demuxed: std.ArrayListUnmanaged(DemuxedPes) = .empty;
        defer demuxed.deinit(self.allocator);
        _ = self.demuxer.push(payload, &demuxed) catch |err| {
            self.stats.ps_errors += 1;
            return err;
        };
        for (demuxed.items, 0..) |*pes, index| {
            out.append(self.allocator, .{
                .pes = pes.*,
                .rtp_timestamp = timestamp,
                .rtp_marker = marker,
            }) catch |err| {
                for (demuxed.items[index..]) |*remaining| {
                    remaining.deinit(self.allocator);
                }
                return err;
            };
            pes.payload = &.{};
        }
        self.stats.delivered_packets += 1;
        self.stats.delivered_bytes += payload.len;
        self.last_delivered_timestamp = timestamp;
    }

    fn gapResync(self: *RtpReceiver) void {
        const dropped_packets = self.reorder.items.len;
        const dropped_bytes = self.reorder_bytes;
        self.clearReorder();
        self.demuxer.reset();
        self.stats.gap_resyncs += 1;
        self.stats.reorder_dropped_packets += dropped_packets;
        self.stats.reorder_dropped_bytes += dropped_bytes;
        self.last_delivered_timestamp = null;
    }

    fn clearReorder(self: *RtpReceiver) void {
        for (self.reorder.items) |packet| {
            self.allocator.free(packet.payload);
        }
        self.reorder.clearRetainingCapacity();
        self.reorder_bytes = 0;
    }
};

fn findBuffered(receiver: *const RtpReceiver, sequence: u16) ?usize {
    for (receiver.reorder.items, 0..) |packet, index| {
        if (packet.sequence == sequence) return index;
    }
    return null;
}

pub const H264AccessUnitInfo = struct {
    nal_units: usize,
    keyframe: bool,
};

const H264NalKind = enum {
    primary_vcl,
    partition_vcl,
    aud,
    parameter_set,
    other,
};

const H264NalInfo = struct {
    kind: H264NalKind,
    keyframe: bool = false,
    first_mb_zero: bool = false,
};

/// Validates structural H.264 Annex B framing and detects an IDR NAL unit.
/// NAL payloads are never decoded.
pub fn inspectH264AnnexB(input: []const u8) PsError!H264AccessUnitInfo {
    const first_start = findAnnexBStartCode(input, 0) orelse
        return error.ProtocolViolation;
    for (input[0..first_start.index]) |byte| {
        if (byte != 0) return error.ProtocolViolation;
    }

    var nal_units: usize = 0;
    var keyframe = false;
    var start = first_start;
    while (true) {
        const next_start = findAnnexBStartCode(
            input,
            start.index + start.length,
        );
        const end = if (next_start) |value| value.index else input.len;
        const nal = input[start.index..end];
        const info = try inspectH264NalWithStartCode(nal);
        if (info.keyframe) keyframe = true;
        nal_units += 1;
        start = next_start orelse break;
    }
    return .{ .nal_units = nal_units, .keyframe = keyframe };
}

fn inspectH264NalWithStartCode(nal: []const u8) PsError!H264NalInfo {
    const start_length = startCodeLength(nal) orelse
        return error.ProtocolViolation;
    if (nal.len <= start_length) return error.ProtocolViolation;
    const header = nal[start_length];
    if ((header & 0x80) != 0) return error.ProtocolViolation;
    const nal_type = header & 0x1f;
    if (nal_type == 0 or nal_type > 23) return error.ProtocolViolation;
    const minimum_payload: usize = switch (nal_type) {
        10, 11 => 0,
        else => 1,
    };
    if (nal.len < start_length + 1 + minimum_payload) {
        return error.ProtocolViolation;
    }

    return switch (nal_type) {
        1, 2, 5 => .{
            .kind = .primary_vcl,
            .keyframe = nal_type == 5,
            .first_mb_zero = (nal[start_length + 1] & 0x80) != 0,
        },
        3, 4 => .{ .kind = .partition_vcl },
        6, 7, 8 => .{ .kind = .parameter_set },
        9 => .{ .kind = .aud },
        else => .{ .kind = .other },
    };
}

fn startCodeLength(input: []const u8) ?usize {
    if (input.len >= 4 and
        input[0] == 0 and
        input[1] == 0 and
        input[2] == 0 and
        input[3] == 1)
    {
        return 4;
    }
    if (input.len >= 3 and
        input[0] == 0 and
        input[1] == 0 and
        input[2] == 1)
    {
        return 3;
    }
    return null;
}

pub const AssembledAccessUnit = struct {
    payload: []u8,
    keyframe: bool,
    timestamp: ?u64,

    pub fn deinit(
        self: *AssembledAccessUnit,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

/// Reassembles a continuous H.264 Annex B stream carried by MPEG-PS PES
/// packets into bounded access units. Boundaries are structural: AUD,
/// parameter-set NALs following a picture, and VCL slices whose
/// `first_mb_in_slice` is zero. No slice payload is decoded.
pub const H264AccessUnitAssembler = struct {
    allocator: std.mem.Allocator,
    max_access_unit_bytes: usize,
    stream: std.ArrayListUnmanaged(u8) = .empty,
    scan_from: usize = 0,
    nal_active: bool = false,
    nal_timestamp: ?u64 = null,
    access_unit: std.ArrayListUnmanaged(u8) = .empty,
    au_timestamp: ?u64 = null,
    au_has_vcl: bool = false,
    au_keyframe: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        max_access_unit_bytes: usize,
    ) PsError!H264AccessUnitAssembler {
        if (max_access_unit_bytes < 1_024 or
            max_access_unit_bytes > max_access_unit_bytes_limit)
        {
            return error.InvalidConfiguration;
        }
        return .{
            .allocator = allocator,
            .max_access_unit_bytes = max_access_unit_bytes,
        };
    }

    pub fn deinit(self: *H264AccessUnitAssembler) void {
        self.stream.deinit(self.allocator);
        self.access_unit.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn reset(self: *H264AccessUnitAssembler) void {
        self.stream.clearRetainingCapacity();
        self.scan_from = 0;
        self.nal_active = false;
        self.nal_timestamp = null;
        self.access_unit.clearRetainingCapacity();
        self.clearAccessUnit();
    }

    pub fn feed(
        self: *H264AccessUnitAssembler,
        bytes: []const u8,
        timestamp: ?u64,
        out: *std.ArrayListUnmanaged(AssembledAccessUnit),
    ) Error!usize {
        errdefer self.reset();
        const initial_out = out.items.len;
        if (bytes.len == 0) return 0;
        try self.stream.appendSlice(self.allocator, bytes);

        while (true) {
            if (!self.nal_active) {
                const first_start = findAnnexBStartCode(
                    self.stream.items,
                    0,
                ) orelse {
                    for (self.stream.items) |byte| {
                        if (byte != 0) return error.ProtocolViolation;
                    }
                    if (self.stream.items.len > 3) {
                        self.removeStreamPrefix(self.stream.items.len - 3);
                    }
                    return out.items.len - initial_out;
                };
                for (self.stream.items[0..first_start.index]) |byte| {
                    if (byte != 0) return error.ProtocolViolation;
                }
                self.removeStreamPrefix(first_start.index);
                self.nal_active = true;
                self.scan_from = first_start.length;
                self.nal_timestamp = timestamp;
                if (self.stream.items.len <= self.scan_from) {
                    return out.items.len - initial_out;
                }
            }

            if (findAnnexBStartCode(self.stream.items, self.scan_from)) |next| {
                const nal = self.stream.items[0..next.index];
                try self.processNal(nal, self.nal_timestamp, out);
                self.removeStreamPrefix(next.index);
                self.nal_active = true;
                self.scan_from = next.length;
                self.nal_timestamp = timestamp;
                if (self.stream.items.len <= self.scan_from) {
                    return out.items.len - initial_out;
                }
                continue;
            }

            if (self.stream.items.len > self.max_access_unit_bytes or
                self.access_unit.items.len >
                    self.max_access_unit_bytes -| self.stream.items.len)
            {
                return error.PacketTooLarge;
            }
            if (self.stream.items.len > 3) {
                self.scan_from = @max(
                    self.scan_from,
                    self.stream.items.len - 3,
                );
            }
            return out.items.len - initial_out;
        }
    }

    pub fn flush(
        self: *H264AccessUnitAssembler,
        out: *std.ArrayListUnmanaged(AssembledAccessUnit),
    ) Error!usize {
        errdefer self.reset();
        const initial_out = out.items.len;
        if (self.nal_active) {
            if (self.stream.items.len != 0) {
                try self.processNal(self.stream.items, self.nal_timestamp, out);
            }
            self.stream.clearRetainingCapacity();
            self.scan_from = 0;
            self.nal_active = false;
            self.nal_timestamp = null;
        } else if (self.stream.items.len != 0) {
            for (self.stream.items) |byte| {
                if (byte != 0) return error.ProtocolViolation;
            }
            self.stream.clearRetainingCapacity();
        }
        if (self.au_has_vcl and self.access_unit.items.len != 0) {
            try self.emit(out);
        } else {
            self.clearAccessUnit();
        }
        return out.items.len - initial_out;
    }

    fn processNal(
        self: *H264AccessUnitAssembler,
        nal: []const u8,
        timestamp: ?u64,
        out: *std.ArrayListUnmanaged(AssembledAccessUnit),
    ) Error!void {
        const info = try inspectH264NalWithStartCode(nal);
        var boundary = false;
        switch (info.kind) {
            .aud => boundary = true,
            .primary_vcl => {
                if (!info.first_mb_zero) {
                    if (!self.au_has_vcl) return;
                } else {
                    boundary = self.au_has_vcl;
                }
            },
            .partition_vcl => {
                if (!self.au_has_vcl) return;
            },
            .parameter_set => boundary = self.au_has_vcl,
            .other => {},
        }

        if (boundary) {
            if (self.au_has_vcl) {
                try self.emit(out);
            } else {
                self.clearAccessUnit();
            }
        }
        if (nal.len > self.max_access_unit_bytes -| self.access_unit.items.len) {
            return error.PacketTooLarge;
        }
        try self.access_unit.appendSlice(self.allocator, nal);
        if (self.au_timestamp == null) self.au_timestamp = timestamp;
        if (info.kind == .primary_vcl or info.kind == .partition_vcl) {
            self.au_has_vcl = true;
        }
        if (info.keyframe) self.au_keyframe = true;
    }

    fn emit(
        self: *H264AccessUnitAssembler,
        out: *std.ArrayListUnmanaged(AssembledAccessUnit),
    ) Error!void {
        if (!self.au_has_vcl or self.access_unit.items.len == 0) {
            self.clearAccessUnit();
            return;
        }
        const payload = try self.allocator.dupe(u8, self.access_unit.items);
        errdefer self.allocator.free(payload);
        try out.append(self.allocator, .{
            .payload = payload,
            .keyframe = self.au_keyframe,
            .timestamp = self.au_timestamp,
        });
        self.clearAccessUnit();
    }

    fn clearAccessUnit(self: *H264AccessUnitAssembler) void {
        self.access_unit.clearRetainingCapacity();
        self.au_timestamp = null;
        self.au_has_vcl = false;
        self.au_keyframe = false;
    }

    fn removeStreamPrefix(
        self: *H264AccessUnitAssembler,
        count: usize,
    ) void {
        if (count == 0) return;
        const remaining = self.stream.items.len - count;
        if (remaining != 0) {
            std.mem.copyForwards(
                u8,
                self.stream.items[0..remaining],
                self.stream.items[count..],
            );
        }
        self.stream.shrinkRetainingCapacity(remaining);
    }
};

const AnnexBStartCode = struct {
    index: usize,
    length: usize,
};

fn findAnnexBStartCode(input: []const u8, start: usize) ?AnnexBStartCode {
    if (input.len < 3 or start > input.len - 3) return null;
    var index = start;
    while (index + 3 <= input.len) : (index += 1) {
        if (index + 4 <= input.len and
            input[index] == 0 and
            input[index + 1] == 0 and
            input[index + 2] == 0 and
            input[index + 3] == 1)
        {
            return .{ .index = index, .length = 4 };
        }
        if (input[index] == 0 and
            input[index + 1] == 0 and
            input[index + 2] == 1)
        {
            return .{ .index = index, .length = 3 };
        }
    }
    return null;
}

pub const BridgeConfig = struct {
    video_track_id: u16 = 1,
    video_stream_id: u8 = 0xe0,
    audio_track_id: ?u16 = null,
    audio_stream_id: ?u8 = null,
    max_access_unit_bytes: usize = default_max_access_unit_bytes,
    rtp: RtpReceiverConfig = .{},

    pub fn validate(self: *const BridgeConfig) PsError!void {
        try self.rtp.validate();
        if (self.video_track_id == 0 or !isVideoStreamId(self.video_stream_id)) {
            return error.InvalidConfiguration;
        }
        if (self.max_access_unit_bytes < 1_024 or
            self.max_access_unit_bytes > max_access_unit_bytes_limit)
        {
            return error.InvalidConfiguration;
        }
        if ((self.audio_track_id == null) != (self.audio_stream_id == null)) {
            return error.InvalidConfiguration;
        }
        if (self.audio_stream_id) |stream_id| {
            if (self.audio_track_id.? == 0 or
                self.audio_track_id.? == self.video_track_id or
                !isAudioStreamId(stream_id))
            {
                return error.InvalidConfiguration;
            }
        }
    }
};

pub const PesOutcome = struct {
    published_video: usize = 0,
    published_audio: usize = 0,
    ignored: bool = false,
};

pub const BridgeOutcome = struct {
    received_pes: usize = 0,
    published_video: usize = 0,
    published_audio: usize = 0,
    ignored_pes: usize = 0,
};

pub const BridgeStats = struct {
    received_pes: u64 = 0,
    published_video: u64 = 0,
    published_audio: u64 = 0,
    keyframes: u64 = 0,
    ignored_video: u64 = 0,
    ignored_audio: u64 = 0,
    ignored_private: u64 = 0,
    empty_pes: u64 = 0,
};

/// Publishes validated GB28181 PES payloads into a shared media pipeline.
///
/// Video PES payloads form a continuous H.264 Annex B stream and may split
/// NAL units or access units across PES boundaries. Completed access units are
/// published when the next boundary arrives or when `finish` is called.
/// Optional audio publishes opaque `samples` payloads without codec parsing.
pub const MediaBridge = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    tracks: []const media.Track,
    config: BridgeConfig,
    receiver: RtpReceiver,
    assembler: H264AccessUnitAssembler,
    video_track: media.Track,
    audio_track: ?media.Track = null,
    next_sequence: u64 = 1,
    stats: BridgeStats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        tracks: []const media.Track,
        config: BridgeConfig,
    ) (PsError || std.mem.Allocator.Error)!MediaBridge {
        try config.validate();
        const video_track = findTrack(tracks, config.video_track_id) orelse
            return error.InvalidConfiguration;
        if (video_track.kind != .video or
            video_track.codec != .h264 or
            video_track.payload_format != .annexb_elementary or
            video_track.clock_rate == 0)
        {
            return error.InvalidConfiguration;
        }
        var audio_track: ?media.Track = null;
        if (config.audio_track_id) |track_id| {
            const track = findTrack(tracks, track_id) orelse
                return error.InvalidConfiguration;
            if (track.kind != .audio or
                track.payload_format != .samples or
                track.clock_rate == 0)
            {
                return error.InvalidConfiguration;
            }
            audio_track = track;
        }
        var receiver = try RtpReceiver.init(allocator, config.rtp);
        errdefer receiver.deinit();
        var assembler = try H264AccessUnitAssembler.init(
            allocator,
            config.max_access_unit_bytes,
        );
        errdefer assembler.deinit();
        return .{
            .allocator = allocator,
            .producer = producer,
            .tracks = tracks,
            .config = config,
            .receiver = receiver,
            .assembler = assembler,
            .video_track = video_track,
            .audio_track = audio_track,
        };
    }

    pub fn deinit(self: *MediaBridge) void {
        self.assembler.deinit();
        self.receiver.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *MediaBridge) void {
        self.receiver.reset();
        self.assembler.reset();
    }

    pub fn handleDatagram(
        self: *MediaBridge,
        datagram: []const u8,
        wallclock_ns: u64,
    ) (PsError || rtp.RtpError || core.Error ||
        std.mem.Allocator.Error)!BridgeOutcome {
        var received: std.ArrayListUnmanaged(ReceivedPes) = .empty;
        defer {
            for (received.items) |*item| item.deinit(self.allocator);
            received.deinit(self.allocator);
        }
        const gap_resyncs = self.receiver.stats.gap_resyncs;
        const ssrc_changes = self.receiver.stats.ssrc_changes;
        _ = self.receiver.handleDatagram(datagram, &received) catch |err| {
            self.assembler.reset();
            return err;
        };
        if (self.receiver.stats.gap_resyncs != gap_resyncs or
            self.receiver.stats.ssrc_changes != ssrc_changes)
        {
            self.assembler.reset();
        }

        var outcome: BridgeOutcome = .{ .received_pes = received.items.len };
        for (received.items) |*item| {
            const result = try self.publishPes(
                &item.pes,
                item.rtp_timestamp,
                wallclock_ns,
            );
            outcome.published_video += result.published_video;
            outcome.published_audio += result.published_audio;
            if (result.ignored) outcome.ignored_pes += 1;
        }
        return outcome;
    }

    pub fn publishPes(
        self: *MediaBridge,
        pes: *const DemuxedPes,
        fallback_rtp_timestamp: ?u32,
        wallclock_ns: u64,
    ) (PsError || core.Error || std.mem.Allocator.Error)!PesOutcome {
        self.stats.received_pes += 1;
        if (pes.stream_id == self.config.video_stream_id) {
            return self.publishVideo(pes, fallback_rtp_timestamp, wallclock_ns);
        }
        if (self.config.audio_stream_id) |stream_id| {
            if (pes.stream_id == stream_id) {
                return self.publishAudio(pes, fallback_rtp_timestamp, wallclock_ns);
            }
        }
        if (pes.isVideo()) {
            self.stats.ignored_video += 1;
        } else if (pes.isAudio()) {
            self.stats.ignored_audio += 1;
        } else {
            self.stats.ignored_private += 1;
        }
        return .{ .ignored = true };
    }

    pub fn finish(
        self: *MediaBridge,
        wallclock_ns: u64,
    ) (PsError || core.Error || std.mem.Allocator.Error)!BridgeOutcome {
        var units: std.ArrayListUnmanaged(AssembledAccessUnit) = .empty;
        defer {
            for (units.items) |*unit| unit.deinit(self.allocator);
            units.deinit(self.allocator);
        }
        _ = try self.assembler.flush(&units);
        var outcome: BridgeOutcome = .{};
        for (units.items) |*unit| {
            try self.publishVideoAccessUnit(unit, wallclock_ns);
            outcome.published_video += 1;
        }
        return outcome;
    }

    fn publishVideo(
        self: *MediaBridge,
        pes: *const DemuxedPes,
        fallback_rtp_timestamp: ?u32,
        wallclock_ns: u64,
    ) (PsError || core.Error || std.mem.Allocator.Error)!PesOutcome {
        if (pes.payload.len == 0) {
            self.stats.empty_pes += 1;
            return .{ .ignored = true };
        }
        const timestamp: ?u64 = pes.pts orelse
            (if (fallback_rtp_timestamp) |value| @as(u64, value) else null);
        var units: std.ArrayListUnmanaged(AssembledAccessUnit) = .empty;
        defer {
            for (units.items) |*unit| unit.deinit(self.allocator);
            units.deinit(self.allocator);
        }
        _ = try self.assembler.feed(pes.payload, timestamp, &units);
        var outcome: PesOutcome = .{};
        for (units.items) |*unit| {
            try self.publishVideoAccessUnit(unit, wallclock_ns);
            outcome.published_video += 1;
        }
        return outcome;
    }

    fn publishVideoAccessUnit(
        self: *MediaBridge,
        unit: *const AssembledAccessUnit,
        wallclock_ns: u64,
    ) (core.Error || std.mem.Allocator.Error)!void {
        const raw_ticks = unit.timestamp orelse 0;
        const ticks = scaleTimestamp(
            raw_ticks,
            ps_clock_rate,
            self.video_track.clock_rate,
        );
        const packet = try copyPacket(self.allocator, unit.payload);
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = self.video_track.id,
            .sequence = self.next_sequence,
            .presentation = .{
                .ticks = ticks,
                .clock_rate = self.video_track.clock_rate,
            },
            .duration_ticks = 0,
            .wallclock_ns = wallclock_ns,
            .flags = .{
                .keyframe = unit.keyframe,
                .ends_access_unit = true,
                .recoverable = true,
            },
            .payload = packet,
        };
        try self.producer.publish(&frame, self.tracks);
        self.next_sequence += 1;
        self.stats.published_video += 1;
        if (unit.keyframe) self.stats.keyframes += 1;
    }

    fn publishAudio(
        self: *MediaBridge,
        pes: *const DemuxedPes,
        fallback_rtp_timestamp: ?u32,
        wallclock_ns: u64,
    ) (core.Error || std.mem.Allocator.Error)!PesOutcome {
        if (pes.payload.len == 0) {
            self.stats.empty_pes += 1;
            return .{ .ignored = true };
        }
        const track = self.audio_track.?;
        const raw_ticks = pes.pts orelse
            @as(u64, fallback_rtp_timestamp orelse 0);
        const ticks = scaleTimestamp(raw_ticks, ps_clock_rate, track.clock_rate);
        const packet = try copyPacket(self.allocator, pes.payload);
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = track.id,
            .sequence = self.next_sequence,
            .presentation = .{
                .ticks = ticks,
                .clock_rate = track.clock_rate,
            },
            .duration_ticks = 0,
            .wallclock_ns = wallclock_ns,
            .flags = .{
                .keyframe = false,
                .ends_access_unit = true,
                .recoverable = true,
            },
            .payload = packet,
        };
        try self.producer.publish(&frame, self.tracks);
        self.next_sequence += 1;
        self.stats.published_audio += 1;
        return .{ .published_audio = 1 };
    }
};

fn findTrack(tracks: []const media.Track, id: u16) ?media.Track {
    for (tracks) |track| {
        if (track.id == id) return track;
    }
    return null;
}

fn copyPacket(
    allocator: std.mem.Allocator,
    payload: []const u8,
) std.mem.Allocator.Error!net.Packet {
    var packet = try net.Packet.allocate(allocator, payload.len);
    errdefer packet.release();
    @memcpy(packet.bytes(), payload);
    return packet;
}

pub fn scaleTimestamp(ticks: u64, from_rate: u32, to_rate: u32) u64 {
    if (from_rate == to_rate) return ticks;
    const rounded = @as(u128, ticks) * @as(u128, to_rate) +
        @as(u128, from_rate / 2);
    return @truncate(rounded / @as(u128, from_rate));
}

fn appendU16(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u16,
) std.mem.Allocator.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try output.appendSlice(allocator, &bytes);
}

fn appendTimestamp(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    prefix: u8,
    value: u64,
) std.mem.Allocator.Error!void {
    try output.append(
        allocator,
        prefix | 0x01 | @as(u8, @intCast((value >> 29) & 0x0e)),
    );
    try output.append(allocator, @truncate((value >> 22) & 0xff));
    try output.append(
        allocator,
        0x01 | @as(u8, @intCast((value >> 14) & 0xfe)),
    );
    try output.append(allocator, @truncate((value >> 7) & 0xff));
    try output.append(
        allocator,
        0x01 | @as(u8, @intCast((value << 1) & 0xfe)),
    );
}

fn appendMpeg2Pes(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    stream_id: u8,
    pts: ?u64,
    dts: ?u64,
    payload: []const u8,
) std.mem.Allocator.Error!void {
    var header: std.ArrayListUnmanaged(u8) = .empty;
    defer header.deinit(allocator);
    var flags2: u8 = 0;
    if (pts) |pts_value| {
        if (dts) |dts_value| {
            try appendTimestamp(&header, allocator, 0x30, pts_value);
            try appendTimestamp(&header, allocator, 0x10, dts_value);
            flags2 = 0xc0;
        } else {
            try appendTimestamp(&header, allocator, 0x20, pts_value);
            flags2 = 0x80;
        }
    }
    const packet_length = 3 + header.items.len + payload.len;
    try output.appendSlice(allocator, &.{ 0, 0, 1, stream_id });
    try appendU16(output, allocator, @intCast(packet_length));
    try output.appendSlice(allocator, &.{
        0x80,
        flags2,
        @intCast(header.items.len),
    });
    try output.appendSlice(allocator, header.items);
    try output.appendSlice(allocator, payload);
}

fn appendMpeg1Pes(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    stream_id: u8,
    pts: ?u64,
    dts: ?u64,
    payload: []const u8,
) std.mem.Allocator.Error!void {
    var header: std.ArrayListUnmanaged(u8) = .empty;
    defer header.deinit(allocator);
    if (pts) |pts_value| {
        if (dts) |dts_value| {
            try appendTimestamp(&header, allocator, 0x30, pts_value);
            try appendTimestamp(&header, allocator, 0x10, dts_value);
        } else {
            try appendTimestamp(&header, allocator, 0x20, pts_value);
        }
    } else {
        try header.append(allocator, 0x0f);
    }
    const packet_length = header.items.len + payload.len;
    try output.appendSlice(allocator, &.{ 0, 0, 1, stream_id });
    try appendU16(output, allocator, @intCast(packet_length));
    try output.appendSlice(allocator, header.items);
    try output.appendSlice(allocator, payload);
}

fn appendMpeg2Pack(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) std.mem.Allocator.Error!void {
    try output.appendSlice(allocator, &.{
        0x00, 0x00, 0x01, 0xba, 0x44, 0x00, 0x04, 0x00,
        0x04, 0x01, 0x43, 0x36, 0x3b, 0xf8,
    });
}

fn appendMpeg1Pack(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) std.mem.Allocator.Error!void {
    try output.appendSlice(allocator, &.{
        0x00, 0x00, 0x01, 0xba, 0x21, 0x00, 0x01, 0x00,
        0x01, 0xa1, 0x9b, 0x1d,
    });
}

fn encodeRtpDatagram(
    allocator: std.mem.Allocator,
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
    payload: []const u8,
    marker: bool,
) (rtp.RtpError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    return rtp.encode(allocator, .{
        .marker = marker,
        .payload_type = default_rtp_payload_type,
        .sequence = sequence,
        .timestamp = timestamp,
        .ssrc = ssrc,
        .payload = payload,
    });
}

fn freeDemuxed(
    allocator: std.mem.Allocator,
    output: *std.ArrayListUnmanaged(DemuxedPes),
) void {
    for (output.items) |*pes| pes.deinit(allocator);
    output.deinit(allocator);
}

fn freeReceived(
    allocator: std.mem.Allocator,
    output: *std.ArrayListUnmanaged(ReceivedPes),
) void {
    for (output.items) |*item| item.deinit(allocator);
    output.deinit(allocator);
}

test "MPEG-PS demux parses recorded MPEG-2 pack and PTS/DTS headers" {
    const allocator = std.testing.allocator;
    const payload = [_]u8{ 0x65, 0x88, 0x84 };
    const pack = [_]u8{
        0x00, 0x00, 0x01, 0xba, 0x44, 0x00, 0x04, 0x00,
        0x04, 0x01, 0x43, 0x36, 0x3b, 0xf8,
    };
    const system = [_]u8{
        0x00, 0x00, 0x01, 0xbb, 0x00, 0x0c, 0xa1, 0x9b, 0x1d,
        0x04, 0x21, 0xff, 0xe0, 0xe0, 0xe6, 0xc0, 0xc0, 0x20,
    };
    var pes: std.ArrayListUnmanaged(u8) = .empty;
    defer pes.deinit(allocator);
    try pes.appendSlice(allocator, &.{
        0x00, 0x00, 0x01, 0xe0, 0x00, 0x14,
        0x80, 0xc1, 0x0e, 0x31, 0x00, 0x03,
        0xec, 0x31, 0x11, 0x00, 0x03, 0x5f,
        0x91, 0xaa, 0xbb, 0xcc, 0xdd,
    });
    try pes.appendSlice(allocator, &payload);

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);

    const wire = try std.mem.concat(
        allocator,
        u8,
        &.{ pack[0..], system[0..], pes.items },
    );
    defer allocator.free(wire);
    try std.testing.expectEqual(@as(usize, 1), try demuxer.push(wire, &output));
    try demuxer.finish();
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.mpeg2_pack_headers);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.system_headers);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.video_pes_packets);
    try std.testing.expectEqual(@as(u8, 0xe0), output.items[0].stream_id);
    try std.testing.expectEqual(@as(u64, 63_000), output.items[0].pts.?);
    try std.testing.expectEqual(@as(u64, 45_000), output.items[0].dts.?);
    try std.testing.expectEqualSlices(u8, &payload, output.items[0].payload);
}

test "MPEG-PS demux parses MPEG-1 pack, stuffing and timestamp variants" {
    const allocator = std.testing.allocator;
    const payload = [_]u8{ 0x00, 0x00, 0x01, 0x65 };
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(allocator);
    try appendMpeg1Pack(&wire, allocator);
    try wire.appendSlice(allocator, &.{
        0x00, 0x00, 0x01, 0xbb, 0x00, 0x0c, 0xa1, 0x9b, 0x1d,
        0x04, 0x21, 0xff, 0xe0, 0xe0, 0xe6, 0xc0, 0xc0, 0x20,
    });
    try appendMpeg1Pes(&wire, allocator, 0xe0, 63_000, 45_000, &payload);
    try appendMpeg1Pes(&wire, allocator, 0xc0, 90_000, null, &.{ 0x11, 0x22 });
    try appendMpeg1Pes(&wire, allocator, 0xbd, null, null, &.{});

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);
    try std.testing.expectEqual(@as(usize, 3), try demuxer.push(wire.items, &output));
    try demuxer.finish();
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.mpeg1_pack_headers);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.video_pes_packets);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.audio_pes_packets);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.private_pes_packets);
    try std.testing.expectEqual(@as(u64, 63_000), output.items[0].pts.?);
    try std.testing.expectEqual(@as(u64, 45_000), output.items[0].dts.?);
    try std.testing.expectEqualSlices(u8, &payload, output.items[0].payload);
    try std.testing.expectEqual(@as(u64, 90_000), output.items[1].pts.?);
    try std.testing.expectEqual(@as(?u64, null), output.items[1].dts);
    try std.testing.expectEqual(@as(usize, 0), output.items[2].payload.len);
}

test "MPEG-PS demux skips control packets and handles zero-length PES" {
    const allocator = std.testing.allocator;
    const payload = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(allocator);
    try wire.appendSlice(allocator, &.{ 0, 0, 1, 0xbb, 0, 2, 0xa1, 0xb2 });
    try wire.appendSlice(allocator, &.{ 0, 0, 1, 0xbc, 0, 3, 0x11, 0x22, 0x33 });
    try wire.appendSlice(allocator, &.{ 0, 0, 1, 0xbe, 0, 2, 0xff, 0xff });
    try wire.appendSlice(allocator, &.{ 0, 0, 1, 0xbf, 0, 1, 0x7f });
    try wire.appendSlice(allocator, &.{
        0x00, 0x00, 0x01, 0xe0, 0x00, 0x00,
        0x80, 0x80, 0x05, 0x21, 0x00, 0x03,
        0xec, 0x31,
    });
    try wire.appendSlice(allocator, &payload);
    try appendMpeg2Pack(&wire, allocator);
    try wire.appendSlice(allocator, &.{ 0, 0, 1, 0xb9 });

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);
    try std.testing.expectEqual(@as(usize, 1), try demuxer.push(wire.items, &output));
    try demuxer.finish();
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.system_headers);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.program_stream_maps);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.padding_packets);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.private_stream_2_packets);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.zero_length_pes_packets);
    try std.testing.expectEqual(@as(u64, 1), demuxer.stats.program_end_codes);
    try std.testing.expectEqual(@as(u64, 63_000), output.items[0].pts.?);
    try std.testing.expectEqualSlices(u8, &payload, output.items[0].payload);
}

test "MPEG-PS demux tolerates every one-byte chunk boundary" {
    const allocator = std.testing.allocator;
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(allocator);
    try appendMpeg2Pack(&wire, allocator);
    try appendMpeg2Pes(&wire, allocator, 0xe0, 90_000, null, &.{ 0x65, 1 });
    try appendMpeg1Pack(&wire, allocator);
    try appendMpeg1Pes(&wire, allocator, 0xc0, 93_000, null, &.{ 0x11, 0x22 });
    try appendMpeg2Pes(&wire, allocator, 0xe0, 96_000, null, &.{ 0x41, 3 });

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);
    for (wire.items) |byte| {
        const chunk = [_]u8{byte};
        _ = try demuxer.push(&chunk, &output);
    }
    try demuxer.finish();
    try std.testing.expectEqual(@as(usize, 3), output.items.len);
    try std.testing.expectEqualSlices(u8, &.{ 0x65, 1 }, output.items[0].payload);
    try std.testing.expectEqualSlices(u8, &.{ 0x11, 0x22 }, output.items[1].payload);
    try std.testing.expectEqualSlices(u8, &.{ 0x41, 3 }, output.items[2].payload);
}

test "MPEG-PS demux resyncs, rejects malformed headers and enforces limits" {
    const allocator = std.testing.allocator;
    var pes: std.ArrayListUnmanaged(u8) = .empty;
    defer pes.deinit(allocator);
    try appendMpeg2Pes(&pes, allocator, 0xe0, 90_000, null, &.{0x65});
    const garbage = [_]u8{ 0x12, 0x34, 0xaa, 0xbb, 0xcc };
    const wire = try std.mem.concat(
        allocator,
        u8,
        &.{ garbage[0..], pes.items },
    );
    defer allocator.free(wire);

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);
    try std.testing.expectEqual(@as(usize, 1), try demuxer.push(wire, &output));
    try std.testing.expectEqual(@as(u64, garbage.len), demuxer.stats.resync_bytes);
    try demuxer.finish();

    const invalid_pack = [_]u8{
        0, 0, 1, 0xba, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    try std.testing.expectError(
        error.InvalidPackHeader,
        demuxer.push(&invalid_pack, &output),
    );
    try std.testing.expectEqual(@as(usize, 0), demuxer.availableBytes());

    const invalid_pes = [_]u8{
        0, 0, 1, 0xe0, 0, 3, 0x80, 0x40, 0x00,
    };
    try std.testing.expectError(
        error.InvalidPesHeader,
        demuxer.push(&invalid_pes, &output),
    );

    const truncated = [_]u8{ 0, 0, 1, 0xba, 0x44, 0, 0, 0 };
    try std.testing.expectEqual(@as(usize, 0), try demuxer.push(&truncated, &output));
    try std.testing.expectError(error.Truncated, demuxer.finish());
    demuxer.reset();

    var small = try PsDemuxer.init(allocator, .{
        .max_buffer_bytes = 64,
        .max_pes_packet_bytes = 32,
        .max_control_bytes = 16,
    });
    defer small.deinit();
    var too_big: [65]u8 = @splat(0);
    try std.testing.expectError(error.BufferTooLarge, small.push(&too_big, &output));
    const too_big_pes = [_]u8{ 0, 0, 1, 0xe0, 0, 0, 0x80, 0, 0 } ++
        @as([30]u8, @splat(0));
    try std.testing.expectError(error.PacketTooLarge, small.push(&too_big_pes, &output));
    const too_big_header = [_]u8{ 0, 0, 1, 0xbb, 0, 11 } ++
        @as([11]u8, @splat(0));
    try std.testing.expectError(
        error.HeaderTooLarge,
        small.push(&too_big_header, &output),
    );
}

test "H264 Annex B validation detects IDR and rejects malformed NAL framing" {
    const access_unit = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    const key = try inspectH264AnnexB(&access_unit);
    try std.testing.expectEqual(@as(usize, 3), key.nal_units);
    try std.testing.expect(key.keyframe);

    const non_key = try inspectH264AnnexB(&[_]u8{
        0x00, 0x00, 0x01, 0x41, 0x9a,
    });
    try std.testing.expectEqual(@as(usize, 1), non_key.nal_units);
    try std.testing.expect(!non_key.keyframe);

    const leading_zeros = try inspectH264AnnexB(&[_]u8{
        0x00, 0x00, 0x00, 0x00, 0x01, 0x41, 0x9a,
    });
    try std.testing.expect(!leading_zeros.keyframe);
    try std.testing.expectError(
        error.ProtocolViolation,
        inspectH264AnnexB(&[_]u8{ 0x00, 0x00, 0x01, 0x81, 0x00 }),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        inspectH264AnnexB(&[_]u8{ 0x00, 0x00, 0x01, 0x00, 0x00 }),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        inspectH264AnnexB(&[_]u8{ 0x00, 0x00, 0x01, 0x78, 0x00 }),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        inspectH264AnnexB(&[_]u8{ 0x12, 0x34, 0x56 }),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        inspectH264AnnexB(&[_]u8{ 0x00, 0x00, 0x01, 0x65 }),
    );
}

test "H264 assembler merges slices and splits pictures across chunk boundaries" {
    const allocator = std.testing.allocator;
    const first_picture = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84, 0x00, 0x00, 0x01,
        0x65, 0x40, 0x11,
    };
    const second_picture = [_]u8{
        0x00, 0x00, 0x01, 0x41, 0x9a, 0x20,
    };

    var assembler = try H264AccessUnitAssembler.init(allocator, 1_024);
    defer assembler.deinit();
    var output: std.ArrayListUnmanaged(AssembledAccessUnit) = .empty;
    defer {
        for (output.items) |*unit| unit.deinit(allocator);
        output.deinit(allocator);
    }

    for (first_picture) |byte| {
        const chunk = [_]u8{byte};
        _ = try assembler.feed(&chunk, 90_000, &output);
    }
    for (second_picture) |byte| {
        const chunk = [_]u8{byte};
        _ = try assembler.feed(&chunk, 93_000, &output);
    }
    _ = try assembler.flush(&output);

    try std.testing.expectEqual(@as(usize, 2), output.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &first_picture,
        output.items[0].payload,
    );
    try std.testing.expect(output.items[0].keyframe);
    try std.testing.expectEqual(@as(?u64, 90_000), output.items[0].timestamp);
    try std.testing.expectEqualSlices(
        u8,
        &second_picture,
        output.items[1].payload,
    );
    try std.testing.expect(!output.items[1].keyframe);
    try std.testing.expectEqual(@as(?u64, 93_000), output.items[1].timestamp);
}

test "H264 assembler rejects invalid NALs and oversized access units" {
    const allocator = std.testing.allocator;
    var assembler = try H264AccessUnitAssembler.init(allocator, 1_024);
    defer assembler.deinit();
    var output: std.ArrayListUnmanaged(AssembledAccessUnit) = .empty;
    defer {
        for (output.items) |*unit| unit.deinit(allocator);
        output.deinit(allocator);
    }

    try std.testing.expectError(
        error.ProtocolViolation,
        assembler.feed(
            &.{ 0x00, 0x00, 0x01, 0x78, 0x00, 0x00, 0x00, 0x01, 0x41, 0x9a },
            null,
            &output,
        ),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        assembler.feed(&.{ 1, 2, 3 }, null, &output),
    );

    var large: [1_026]u8 = @splat(0);
    large[2] = 1;
    large[3] = 0x41;
    large[4] = 0x9a;
    try std.testing.expectError(
        error.PacketTooLarge,
        assembler.feed(&large, null, &output),
    );
}

test "RTP receiver reorders, deduplicates and isolates SSRC changes" {
    const allocator = std.testing.allocator;
    var receiver = try RtpReceiver.init(allocator, .{});
    defer receiver.deinit();
    var output: std.ArrayListUnmanaged(ReceivedPes) = .empty;
    defer freeReceived(allocator, &output);

    var pes_a: std.ArrayListUnmanaged(u8) = .empty;
    defer pes_a.deinit(allocator);
    try appendMpeg1Pes(&pes_a, allocator, 0xe0, 9_000, null, &.{0xaa});
    var pes_b: std.ArrayListUnmanaged(u8) = .empty;
    defer pes_b.deinit(allocator);
    try appendMpeg1Pes(&pes_b, allocator, 0xe0, 12_000, null, &.{0xbb});
    var pes_c: std.ArrayListUnmanaged(u8) = .empty;
    defer pes_c.deinit(allocator);
    try appendMpeg1Pes(&pes_c, allocator, 0xe0, 15_000, null, &.{0xcc});
    var pes_d: std.ArrayListUnmanaged(u8) = .empty;
    defer pes_d.deinit(allocator);
    try appendMpeg1Pes(&pes_d, allocator, 0xe0, 18_000, null, &.{0xdd});

    const first = try encodeRtpDatagram(allocator, 10, 9_000, 0x1111, pes_a.items, true);
    defer allocator.free(first);
    const third = try encodeRtpDatagram(allocator, 12, 9_000, 0x1111, pes_c.items, true);
    defer allocator.free(third);
    const third_dup = try encodeRtpDatagram(
        allocator,
        12,
        9_000,
        0x1111,
        pes_c.items,
        true,
    );
    defer allocator.free(third_dup);
    const second = try encodeRtpDatagram(allocator, 11, 9_000, 0x1111, pes_b.items, true);
    defer allocator.free(second);
    const second_dup = try encodeRtpDatagram(
        allocator,
        11,
        9_000,
        0x1111,
        pes_b.items,
        true,
    );
    defer allocator.free(second_dup);
    const switched = try encodeRtpDatagram(
        allocator,
        13,
        18_000,
        0x2222,
        pes_d.items,
        true,
    );
    defer allocator.free(switched);
    const wrong_type = try rtp.encode(allocator, .{
        .payload_type = 97,
        .sequence = 14,
        .timestamp = 0,
        .ssrc = 0x2222,
        .payload = pes_a.items,
    });
    defer allocator.free(wrong_type);

    _ = try receiver.handleDatagram(first, &output);
    _ = try receiver.handleDatagram(third, &output);
    _ = try receiver.handleDatagram(third_dup, &output);
    _ = try receiver.handleDatagram(second, &output);
    _ = try receiver.handleDatagram(second_dup, &output);
    _ = try receiver.handleDatagram(wrong_type, &output);
    _ = try receiver.handleDatagram(switched, &output);

    try std.testing.expectEqual(@as(usize, 4), output.items.len);
    const expected = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    for (expected, output.items) |byte, item| {
        try std.testing.expectEqual(@as(usize, 1), item.pes.payload.len);
        try std.testing.expectEqual(byte, item.pes.payload[0]);
    }
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.reordered_packets);
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.duplicate_packets);
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.stale_packets);
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.payload_type_mismatches);
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.ssrc_changes);
    try std.testing.expectEqual(@as(u64, 4), receiver.stats.delivered_packets);

    try std.testing.expectError(
        error.Truncated,
        receiver.handleDatagram(&.{ 0x80, 0x60, 0x00 }, &output),
    );
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.rtp_errors);
}

test "RTP receiver resynchronizes on bounded gaps and timestamp changes" {
    const allocator = std.testing.allocator;
    const payload = [_]u8{ 0x00, 0x00, 0x01, 0xe0, 0x00, 0x01, 0x0f };
    var receiver = try RtpReceiver.init(allocator, .{
        .max_reorder_packets = 2,
        .max_reorder_bytes = 256,
    });
    defer receiver.deinit();
    var output: std.ArrayListUnmanaged(ReceivedPes) = .empty;
    defer freeReceived(allocator, &output);

    const packet1 = try encodeRtpDatagram(allocator, 1, 1_000, 7, &payload, true);
    defer allocator.free(packet1);
    const packet3 = try encodeRtpDatagram(allocator, 3, 2_000, 7, &payload, true);
    defer allocator.free(packet3);
    _ = try receiver.handleDatagram(packet1, &output);
    _ = try receiver.handleDatagram(packet3, &output);
    try std.testing.expectEqual(@as(usize, 2), output.items.len);
    try std.testing.expectEqual(@as(u64, 1), receiver.stats.gap_resyncs);

    receiver.reset();
    const buffered1 = try encodeRtpDatagram(allocator, 1, 1_000, 7, &payload, true);
    defer allocator.free(buffered1);
    const buffered3 = try encodeRtpDatagram(allocator, 3, 1_000, 7, &payload, true);
    defer allocator.free(buffered3);
    const buffered4 = try encodeRtpDatagram(allocator, 4, 1_000, 7, &payload, true);
    defer allocator.free(buffered4);
    const buffered5 = try encodeRtpDatagram(allocator, 5, 1_000, 7, &payload, true);
    defer allocator.free(buffered5);
    _ = try receiver.handleDatagram(buffered1, &output);
    _ = try receiver.handleDatagram(buffered3, &output);
    _ = try receiver.handleDatagram(buffered4, &output);
    _ = try receiver.handleDatagram(buffered5, &output);
    try std.testing.expectEqual(@as(usize, 4), output.items.len);
    try std.testing.expectEqual(@as(u64, 2), receiver.stats.gap_resyncs);
    try std.testing.expectEqual(@as(u64, 2), receiver.stats.reorder_dropped_packets);
}

const CapturedFrame = struct {
    track_id: u16,
    sequence: u64,
    ticks: u64,
    keyframe: bool,
    bytes: []u8,
};

const CaptureConsumer = struct {
    allocator: std.mem.Allocator,
    frames: [16]CapturedFrame = undefined,
    count: usize = 0,

    fn consumer(self: *CaptureConsumer) media.Consumer {
        return .{
            .id = 11,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = onFrame,
            },
        };
    }

    fn deinit(self: *CaptureConsumer) void {
        for (self.frames[0..self.count]) |frame| {
            self.allocator.free(frame.bytes);
        }
        self.count = 0;
    }

    fn accepts(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn onFrame(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CaptureConsumer = @ptrCast(@alignCast(pointer));
        if (self.count >= self.frames.len) return error.OutOfCapacity;
        const owned = self.allocator.dupe(u8, frame.bytes()) catch
            return error.OutOfMemory;
        self.frames[self.count] = .{
            .track_id = frame.track_id,
            .sequence = frame.sequence,
            .ticks = frame.presentation.ticks,
            .keyframe = frame.flags.keyframe,
            .bytes = owned,
        };
        self.count += 1;
    }
};

test "GB28181 RTP/PS bridge publishes H264 and opaque audio frames" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var capture: CaptureConsumer = .{ .allocator = allocator };
    defer capture.deinit();
    var consumer = capture.consumer();
    try producer.subscribe(&consumer);

    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        media.Track.init(2, .audio, .aac, .samples, 48_000),
    };
    var bridge = try MediaBridge.init(allocator, &producer, &tracks, .{
        .video_track_id = 1,
        .video_stream_id = 0xe0,
        .audio_track_id = 2,
        .audio_stream_id = 0xc0,
    });
    defer bridge.deinit();

    const idr = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    const inter = [_]u8{ 0x00, 0x00, 0x01, 0x41, 0x9a };
    const audio = [_]u8{ 0xde, 0xad, 0xbe, 0xef };

    var ps: std.ArrayListUnmanaged(u8) = .empty;
    defer ps.deinit(allocator);
    try appendMpeg2Pack(&ps, allocator);
    try appendMpeg2Pes(&ps, allocator, 0xe0, 90_000, null, &idr);
    try appendMpeg2Pes(&ps, allocator, 0xc0, 96_000, null, &audio);
    try appendMpeg2Pes(&ps, allocator, 0xe0, 99_000, null, &inter);

    const chunk_size = 17;
    var sequence: u16 = 100;
    var offset: usize = 0;
    var received_total: usize = 0;
    var published_video: usize = 0;
    while (offset < ps.items.len) {
        const end = @min(ps.items.len, offset + chunk_size);
        const datagram = try encodeRtpDatagram(
            allocator,
            sequence,
            90_000,
            0x55aa,
            ps.items[offset..end],
            end == ps.items.len,
        );
        defer allocator.free(datagram);
        const outcome = try bridge.handleDatagram(datagram, 1_000 + sequence);
        received_total += outcome.received_pes;
        published_video += outcome.published_video;
        offset = end;
        sequence +%= 1;
    }
    const finished = try bridge.finish(2_000);
    published_video += finished.published_video;

    try std.testing.expectEqual(@as(usize, 3), received_total);
    try std.testing.expectEqual(@as(usize, 2), published_video);
    try std.testing.expectEqual(@as(usize, 3), capture.count);
    try std.testing.expectEqual(@as(u16, 2), capture.frames[0].track_id);
    try std.testing.expectEqual(@as(u64, 51_200), capture.frames[0].ticks);
    try std.testing.expect(!capture.frames[0].keyframe);
    try std.testing.expectEqualSlices(u8, &audio, capture.frames[0].bytes);
    try std.testing.expectEqual(@as(u16, 1), capture.frames[1].track_id);
    try std.testing.expectEqual(@as(u64, 90_000), capture.frames[1].ticks);
    try std.testing.expect(capture.frames[1].keyframe);
    try std.testing.expectEqualSlices(u8, &idr, capture.frames[1].bytes);
    try std.testing.expectEqual(@as(u16, 1), capture.frames[2].track_id);
    try std.testing.expectEqual(@as(u64, 99_000), capture.frames[2].ticks);
    try std.testing.expect(!capture.frames[2].keyframe);
    try std.testing.expectEqualSlices(u8, &inter, capture.frames[2].bytes);
    try std.testing.expectEqual(@as(u64, 1), capture.frames[0].sequence);
    try std.testing.expectEqual(@as(u64, 2), capture.frames[1].sequence);
    try std.testing.expectEqual(@as(u64, 3), capture.frames[2].sequence);
    try std.testing.expectEqual(@as(u64, 2), bridge.stats.published_video);
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.published_audio);
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.keyframes);
}

test "recorded PS demux output publishes to stream consumers without RTP" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var capture: CaptureConsumer = .{ .allocator = allocator };
    defer capture.deinit();
    var consumer = capture.consumer();
    try producer.subscribe(&consumer);

    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var bridge = try MediaBridge.init(allocator, &producer, &tracks, .{});
    defer bridge.deinit();

    const payload = [_]u8{
        0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00,
        0x00, 0x01, 0x65, 0x88, 0x84,
    };
    var ps: std.ArrayListUnmanaged(u8) = .empty;
    defer ps.deinit(allocator);
    try appendMpeg1Pack(&ps, allocator);
    try appendMpeg1Pes(&ps, allocator, 0xe0, 180_000, null, &payload);

    var demuxer = try PsDemuxer.init(allocator, .{});
    defer demuxer.deinit();
    var output: std.ArrayListUnmanaged(DemuxedPes) = .empty;
    defer freeDemuxed(allocator, &output);
    try std.testing.expectEqual(@as(usize, 1), try demuxer.push(ps.items, &output));
    try demuxer.finish();
    const pushed = try bridge.publishPes(&output.items[0], null, 777);
    try std.testing.expectEqual(@as(usize, 0), pushed.published_video);
    const finished = try bridge.finish(777);
    try std.testing.expectEqual(@as(usize, 1), finished.published_video);
    try std.testing.expectEqual(@as(usize, 1), capture.count);
    try std.testing.expectEqual(@as(u64, 180_000), capture.frames[0].ticks);
    try std.testing.expect(capture.frames[0].keyframe);
    try std.testing.expectEqualSlices(u8, &payload, capture.frames[0].bytes);
}

test "GB28181 bridge uses RTP timestamp fallback and rejects invalid H264" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var capture: CaptureConsumer = .{ .allocator = allocator };
    defer capture.deinit();
    var consumer = capture.consumer();
    try producer.subscribe(&consumer);
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var bridge = try MediaBridge.init(allocator, &producer, &tracks, .{});
    defer bridge.deinit();

    var ps: std.ArrayListUnmanaged(u8) = .empty;
    defer ps.deinit(allocator);
    try appendMpeg2Pes(
        &ps,
        allocator,
        0xe0,
        null,
        null,
        &.{ 0x00, 0x00, 0x01, 0x41, 0x9a },
    );
    const datagram = try encodeRtpDatagram(
        allocator,
        1,
        45_000,
        99,
        ps.items,
        true,
    );
    defer allocator.free(datagram);
    _ = try bridge.handleDatagram(datagram, 55);
    const finished = try bridge.finish(55);
    try std.testing.expectEqual(@as(usize, 1), finished.published_video);
    try std.testing.expectEqual(@as(usize, 1), capture.count);
    try std.testing.expectEqual(@as(u64, 45_000), capture.frames[0].ticks);

    var invalid_ps: std.ArrayListUnmanaged(u8) = .empty;
    defer invalid_ps.deinit(allocator);
    try appendMpeg2Pes(&invalid_ps, allocator, 0xe0, 10, null, &.{ 1, 2, 3 });
    const invalid_datagram = try encodeRtpDatagram(
        allocator,
        2,
        46_000,
        99,
        invalid_ps.items,
        true,
    );
    defer allocator.free(invalid_datagram);
    try std.testing.expectError(
        error.ProtocolViolation,
        bridge.handleDatagram(invalid_datagram, 56),
    );
    try std.testing.expectEqual(@as(usize, 1), capture.count);
    try std.testing.expectEqual(@as(u64, 2), bridge.stats.received_pes);

    try std.testing.expectEqual(
        @as(u64, 48_000),
        scaleTimestamp(90_000, 90_000, 48_000),
    );
}

test "GB28181 bridge drops pending H264 access unit on RTP gap reset" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var capture: CaptureConsumer = .{ .allocator = allocator };
    defer capture.deinit();
    var consumer = capture.consumer();
    try producer.subscribe(&consumer);
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var bridge = try MediaBridge.init(allocator, &producer, &tracks, .{});
    defer bridge.deinit();

    const first_payload = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    const second_payload = [_]u8{
        0x00, 0x00, 0x01, 0x41, 0x9a, 0x20,
    };
    var first_ps: std.ArrayListUnmanaged(u8) = .empty;
    defer first_ps.deinit(allocator);
    try appendMpeg2Pack(&first_ps, allocator);
    try appendMpeg2Pes(&first_ps, allocator, 0xe0, 90_000, null, &first_payload);
    var second_ps: std.ArrayListUnmanaged(u8) = .empty;
    defer second_ps.deinit(allocator);
    try appendMpeg2Pack(&second_ps, allocator);
    try appendMpeg2Pes(&second_ps, allocator, 0xe0, 100_000, null, &second_payload);

    const first = try encodeRtpDatagram(
        allocator,
        1,
        9_000,
        5,
        first_ps.items,
        true,
    );
    defer allocator.free(first);
    const second = try encodeRtpDatagram(
        allocator,
        5,
        10_000,
        5,
        second_ps.items,
        true,
    );
    defer allocator.free(second);

    const first_outcome = try bridge.handleDatagram(first, 10);
    try std.testing.expectEqual(@as(usize, 1), first_outcome.received_pes);
    try std.testing.expectEqual(@as(usize, 0), first_outcome.published_video);
    const second_outcome = try bridge.handleDatagram(second, 20);
    try std.testing.expectEqual(@as(usize, 1), second_outcome.received_pes);
    const finished = try bridge.finish(30);
    try std.testing.expectEqual(@as(usize, 1), finished.published_video);

    try std.testing.expectEqual(@as(usize, 1), capture.count);
    try std.testing.expectEqual(@as(u64, 100_000), capture.frames[0].ticks);
    try std.testing.expect(!capture.frames[0].keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &second_payload,
        capture.frames[0].bytes,
    );
    try std.testing.expectEqual(@as(u64, 1), bridge.receiver.stats.gap_resyncs);
}
