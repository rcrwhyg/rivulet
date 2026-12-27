const std = @import("std");
const sctp = @import("webrtc_sctp.zig");

/// Bounded, sans-I/O SCTP DATA/SACK delivery state for one established
/// association. Socket I/O, timers, retransmission scheduling callers, DCEP
/// and stream message reassembly remain adapter or later-milestone concerns.
pub const Error = sctp.SctpError;

pub const maximum_sent_capacity: usize = 1_024;
pub const maximum_reorder_capacity: usize = 256;
pub const maximum_duplicate_tsns: usize = 16;

pub const Options = struct {
    maximum_sent_chunks: usize = 128,
    maximum_reorder_chunks: usize = 64,
    retransmission_timeout_us: u64 = 200_000,
    maximum_retransmits: u8 = 5,

    pub fn validate(self: *const Options) Error!void {
        if (self.maximum_sent_chunks == 0 or
            self.maximum_sent_chunks > maximum_sent_capacity)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_reorder_chunks == 0 or
            self.maximum_reorder_chunks > maximum_reorder_capacity)
        {
            return error.InvalidArgument;
        }
        if (self.retransmission_timeout_us == 0 or
            self.retransmission_timeout_us > 60_000_000)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_retransmits > 16) return error.InvalidArgument;
    }
};

pub const Config = struct {
    local_port: u16 = sctp.default_webrtc_sctp_port,
    remote_port: u16 = sctp.default_webrtc_sctp_port,
    local_verification_tag: u32,
    remote_verification_tag: u32,
    local_initial_tsn: u32,
    remote_initial_tsn: u32,
    outbound_streams: u16 = 1024,
    inbound_streams: u16 = 1024,
    advertised_receiver_window_credit: u32 = 65_536,
    options: Options = .{},

    pub fn validate(self: *const Config) Error!void {
        if (self.local_port == 0 or self.remote_port == 0) return error.InvalidArgument;
        if (self.local_verification_tag == 0 or self.remote_verification_tag == 0) {
            return error.InvalidArgument;
        }
        if (self.outbound_streams == 0 or self.inbound_streams == 0) {
            return error.InvalidArgument;
        }
        if (self.advertised_receiver_window_credit == 0) return error.InvalidArgument;
        try self.options.validate();
    }

    pub fn fromAssociation(
        association: *const sctp.Association,
        options: Options,
    ) Error!Config {
        if (association.state != .established) return error.InvalidState;
        const config: Config = .{
            .local_port = association.local_port,
            .remote_port = association.remote_port,
            .local_verification_tag = association.local_verification_tag,
            .remote_verification_tag = association.remote_verification_tag,
            .local_initial_tsn = association.local_initial_tsn,
            .remote_initial_tsn = association.remote_initial_tsn,
            .outbound_streams = association.local_outbound_streams,
            .inbound_streams = association.local_inbound_streams,
            .advertised_receiver_window_credit = association.advertised_receiver_window_credit,
            .options = options,
        };
        try config.validate();
        return config;
    }
};

pub const SendDataRequest = struct {
    stream_id: u16,
    ppid: u32,
    user_data: []const u8,
    unordered: bool = false,
    immediate_sack: bool = false,
};

pub const max_fragment_payload: usize =
    sctp.max_packet_bytes - sctp.common_header_length - sctp.data_chunk_fixed_length;

pub const SendMessageRequest = struct {
    stream_id: u16,
    ppid: u32,
    user_data: []const u8,
    unordered: bool = false,
    immediate_sack: bool = false,
    maximum_fragment_bytes: usize = max_fragment_payload,
};

pub const SendMessageOutcome = struct {
    packets: []OutboundData,

    pub fn deinit(self: *SendMessageOutcome, allocator: std.mem.Allocator) void {
        for (self.packets) |*packet| packet.deinit(allocator);
        allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const OutboundData = struct {
    datagram: []u8,
    tsn: u32,

    pub fn deinit(self: *OutboundData, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const DeliveredData = struct {
    tsn: u32,
    flags: u8,
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    user_data: []u8,

    pub fn deinit(self: *DeliveredData, allocator: std.mem.Allocator) void {
        allocator.free(self.user_data);
        self.* = undefined;
    }
};

pub const InboundOutcome = struct {
    delivered: []DeliveredData = &.{},
    delivered_count: usize = 0,
    data_chunks: usize = 0,
    duplicates: usize = 0,
    buffered_out_of_order: usize = 0,
    dropped_out_of_order: usize = 0,
    sacked_sent_chunks: usize = 0,
    ack_required: bool = false,

    pub fn deinit(self: *InboundOutcome, allocator: std.mem.Allocator) void {
        for (self.delivered) |*item| item.deinit(allocator);
        if (self.delivered.len != 0) allocator.free(self.delivered);
        self.* = undefined;
    }
};

pub const Stats = struct {
    sent_chunks: u64,
    received_chunks: u64,
    duplicate_chunks: u64,
    buffered_out_of_order: u64,
    dropped_out_of_order: u64,
    retransmissions_sent: u64,
    sacked_sent_chunks: u64,
};

pub const MessageAssemblerOptions = struct {
    maximum_message_bytes: usize = 256 * 1024,
    maximum_streams: usize = 32,
    maximum_fragments_per_message: usize = 1024,

    pub fn validate(self: *const MessageAssemblerOptions) Error!void {
        if (self.maximum_message_bytes == 0 or
            self.maximum_message_bytes > 4 * 1024 * 1024)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_streams == 0 or self.maximum_streams > 256) {
            return error.InvalidArgument;
        }
        if (self.maximum_fragments_per_message == 0 or
            self.maximum_fragments_per_message > 4096)
        {
            return error.InvalidArgument;
        }
    }
};

pub const ReassembledMessage = struct {
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    user_data: []u8,

    pub fn deinit(self: *ReassembledMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.user_data);
        self.* = undefined;
    }
};

const SentData = struct {
    tsn: u32,
    chunk_wire: []u8,
    sent_at_us: u64,
    retransmit_count: u8 = 0,
};

const BufferedData = struct {
    tsn: u32,
    flags: u8,
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    user_data: []u8,

    fn deinit(self: *BufferedData, allocator: std.mem.Allocator) void {
        allocator.free(self.user_data);
        self.* = undefined;
    }
};

const Assembly = struct {
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    bytes: std.ArrayListUnmanaged(u8) = .empty,
    fragment_count: usize = 0,

    fn deinit(self: *Assembly, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
        self.* = undefined;
    }
};

pub const SctpMessageAssembler = struct {
    allocator: std.mem.Allocator,
    options: MessageAssemblerOptions,
    assemblies: std.ArrayListUnmanaged(Assembly) = .empty,

    pub fn init(
        allocator: std.mem.Allocator,
        options: MessageAssemblerOptions,
    ) Error!SctpMessageAssembler {
        try options.validate();
        return .{
            .allocator = allocator,
            .options = options,
        };
    }

    pub fn deinit(self: *SctpMessageAssembler) void {
        for (self.assemblies.items) |*assembly| assembly.deinit(self.allocator);
        self.assemblies.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn push(
        self: *SctpMessageAssembler,
        chunk: *const DeliveredData,
    ) Error!?ReassembledMessage {
        if ((chunk.flags & sctp.data_flag_reserved_mask) != 0) {
            return error.ProtocolViolation;
        }
        const begins = (chunk.flags & sctp.data_flag_begin) != 0;
        const ends = (chunk.flags & sctp.data_flag_end) != 0;
        var existing_index: ?usize = null;
        for (self.assemblies.items, 0..) |assembly, index| {
            if (assembly.stream_id == chunk.stream_id) {
                existing_index = index;
                break;
            }
        }
        if (begins) {
            if (existing_index) |index| {
                self.discardAssembly(index);
                return error.ProtocolViolation;
            }
            if (chunk.user_data.len > self.options.maximum_message_bytes) {
                return error.PacketTooLarge;
            }
            if (ends) {
                const owned = try self.allocator.dupe(u8, chunk.user_data);
                errdefer self.allocator.free(owned);
                return .{
                    .stream_id = chunk.stream_id,
                    .stream_sequence = chunk.stream_sequence,
                    .ppid = chunk.ppid,
                    .user_data = owned,
                };
            }
            if (self.assemblies.items.len >= self.options.maximum_streams) {
                return error.OutOfCapacity;
            }
            var assembly: Assembly = .{
                .stream_id = chunk.stream_id,
                .stream_sequence = chunk.stream_sequence,
                .ppid = chunk.ppid,
                .fragment_count = 1,
            };
            errdefer assembly.deinit(self.allocator);
            try assembly.bytes.appendSlice(self.allocator, chunk.user_data);
            try self.assemblies.append(self.allocator, assembly);
            return null;
        }
        const index = existing_index orelse return error.ProtocolViolation;
        if (self.assemblies.items[index].ppid != chunk.ppid or
            self.assemblies.items[index].stream_sequence != chunk.stream_sequence)
        {
            self.discardAssembly(index);
            return error.ProtocolViolation;
        }
        if (self.assemblies.items[index].fragment_count >=
            self.options.maximum_fragments_per_message)
        {
            self.discardAssembly(index);
            return error.PacketTooLarge;
        }
        if (chunk.user_data.len >
            self.options.maximum_message_bytes -
                self.assemblies.items[index].bytes.items.len)
        {
            self.discardAssembly(index);
            return error.PacketTooLarge;
        }
        try self.assemblies.items[index].bytes.appendSlice(
            self.allocator,
            chunk.user_data,
        );
        self.assemblies.items[index].fragment_count += 1;
        if (!ends) return null;
        var completed = self.assemblies.orderedRemove(index);
        errdefer completed.deinit(self.allocator);
        const owned = try completed.bytes.toOwnedSlice(self.allocator);
        completed.bytes = .empty;
        return .{
            .stream_id = completed.stream_id,
            .stream_sequence = completed.stream_sequence,
            .ppid = completed.ppid,
            .user_data = owned,
        };
    }

    pub fn activeAssemblyCount(self: *const SctpMessageAssembler) usize {
        return self.assemblies.items.len;
    }

    fn discardAssembly(self: *SctpMessageAssembler, index: usize) void {
        var assembly = self.assemblies.orderedRemove(index);
        assembly.deinit(self.allocator);
    }
};

pub const SctpDataEndpoint = struct {
    allocator: std.mem.Allocator,
    local_port: u16,
    remote_port: u16,
    local_verification_tag: u32,
    remote_verification_tag: u32,
    advertised_receiver_window_credit: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    options: Options,
    next_local_tsn: u32,
    peer_cumulative_tsn: u32,
    next_expected_remote_tsn: u32,
    outbound_stream_sequences: []u16,
    sent: std.ArrayListUnmanaged(SentData) = .empty,
    reorder: std.ArrayListUnmanaged(BufferedData) = .empty,
    duplicate_tsns: [maximum_duplicate_tsns]u32 = @splat(0),
    duplicate_tsn_count: usize = 0,
    sack_needed: bool = false,
    data_sent: u64 = 0,
    data_received: u64 = 0,
    duplicates_received: u64 = 0,
    buffered_out_of_order: u64 = 0,
    dropped_out_of_order: u64 = 0,
    retransmissions_sent: u64 = 0,
    sacked_sent_chunks: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) Error!SctpDataEndpoint {
        try config.validate();
        const stream_sequences = try allocator.alloc(u16, config.outbound_streams);
        @memset(stream_sequences, 0);
        return .{
            .allocator = allocator,
            .local_port = config.local_port,
            .remote_port = config.remote_port,
            .local_verification_tag = config.local_verification_tag,
            .remote_verification_tag = config.remote_verification_tag,
            .advertised_receiver_window_credit = config.advertised_receiver_window_credit,
            .outbound_streams = config.outbound_streams,
            .inbound_streams = config.inbound_streams,
            .options = config.options,
            .next_local_tsn = config.local_initial_tsn,
            .peer_cumulative_tsn = config.remote_initial_tsn -% 1,
            .next_expected_remote_tsn = config.remote_initial_tsn,
            .outbound_stream_sequences = stream_sequences,
        };
    }

    pub fn deinit(self: *SctpDataEndpoint) void {
        for (self.sent.items) |entry| self.allocator.free(entry.chunk_wire);
        self.sent.deinit(self.allocator);
        for (self.reorder.items) |*entry| entry.deinit(self.allocator);
        self.reorder.deinit(self.allocator);
        self.allocator.free(self.outbound_stream_sequences);
        self.* = undefined;
    }

    pub fn sendData(
        self: *SctpDataEndpoint,
        request: SendDataRequest,
        now_us: u64,
    ) Error!OutboundData {
        if (request.stream_id >= self.outbound_streams) return error.InvalidArgument;
        if (self.sent.items.len >= self.options.maximum_sent_chunks) {
            return error.OutOfCapacity;
        }
        var flags: u8 = sctp.data_flag_begin | sctp.data_flag_end;
        if (request.unordered) flags |= sctp.data_flag_unordered;
        if (request.immediate_sack) flags |= sctp.data_flag_immediate;
        const stream_sequence: u16 = if (request.unordered)
            0
        else
            self.outbound_stream_sequences[request.stream_id];
        const tsn = self.next_local_tsn;
        const chunk_wire = try sctp.encodeDataChunk(self.allocator, .{
            .flags = flags,
            .tsn = tsn,
            .stream_id = request.stream_id,
            .stream_sequence = stream_sequence,
            .ppid = request.ppid,
            .user_data = request.user_data,
        });
        errdefer self.allocator.free(chunk_wire);
        const chunks = [_][]const u8{chunk_wire};
        const packet = try sctp.encodePacket(
            self.allocator,
            self.local_port,
            self.remote_port,
            self.remote_verification_tag,
            &chunks,
        );
        errdefer self.allocator.free(packet);
        try self.sent.append(self.allocator, .{
            .tsn = tsn,
            .chunk_wire = chunk_wire,
            .sent_at_us = now_us,
        });
        if (!request.unordered) {
            self.outbound_stream_sequences[request.stream_id] +%= 1;
        }
        self.next_local_tsn +%= 1;
        self.data_sent += 1;
        return .{ .datagram = packet, .tsn = tsn };
    }

    pub fn sendMessage(
        self: *SctpDataEndpoint,
        request: SendMessageRequest,
        now_us: u64,
    ) Error!SendMessageOutcome {
        if (request.stream_id >= self.outbound_streams) return error.InvalidArgument;
        if (request.maximum_fragment_bytes == 0 or
            request.maximum_fragment_bytes > max_fragment_payload)
        {
            return error.InvalidArgument;
        }
        const fragment_count: usize = if (request.user_data.len == 0)
            1
        else
            request.user_data.len / request.maximum_fragment_bytes +
                @intFromBool(request.user_data.len % request.maximum_fragment_bytes != 0);
        if (fragment_count > self.options.maximum_sent_chunks - self.sent.items.len) {
            return error.OutOfCapacity;
        }
        const stream_sequence: u16 = if (request.unordered)
            0
        else
            self.outbound_stream_sequences[request.stream_id];
        const packets = try self.allocator.alloc(OutboundData, fragment_count);
        var packet_count: usize = 0;
        errdefer {
            for (packets[0..packet_count]) |*packet| packet.deinit(self.allocator);
            self.allocator.free(packets);
        }
        const staged = try self.allocator.alloc(SentData, fragment_count);
        var staged_count: usize = 0;
        errdefer {
            for (staged[0..staged_count]) |entry| self.allocator.free(entry.chunk_wire);
            self.allocator.free(staged);
        }
        var fragment_index: usize = 0;
        while (fragment_index < fragment_count) : (fragment_index += 1) {
            const start = fragment_index * request.maximum_fragment_bytes;
            const end = @min(
                start + request.maximum_fragment_bytes,
                request.user_data.len,
            );
            const fragment = request.user_data[start..end];
            var flags: u8 = 0;
            if (fragment_index == 0) flags |= sctp.data_flag_begin;
            if (fragment_index + 1 == fragment_count) flags |= sctp.data_flag_end;
            if (request.unordered) flags |= sctp.data_flag_unordered;
            if (request.immediate_sack) flags |= sctp.data_flag_immediate;
            const tsn = self.next_local_tsn +% @as(u32, @intCast(fragment_index));
            const chunk_wire = try sctp.encodeDataChunk(self.allocator, .{
                .flags = flags,
                .tsn = tsn,
                .stream_id = request.stream_id,
                .stream_sequence = stream_sequence,
                .ppid = request.ppid,
                .user_data = fragment,
            });
            const chunks = [_][]const u8{chunk_wire};
            const packet = sctp.encodePacket(
                self.allocator,
                self.local_port,
                self.remote_port,
                self.remote_verification_tag,
                &chunks,
            ) catch |err| {
                self.allocator.free(chunk_wire);
                return err;
            };
            packets[fragment_index] = .{ .datagram = packet, .tsn = tsn };
            packet_count += 1;
            staged[staged_count] = .{
                .tsn = tsn,
                .chunk_wire = chunk_wire,
                .sent_at_us = now_us,
            };
            staged_count += 1;
        }
        try self.sent.ensureUnusedCapacity(self.allocator, fragment_count);
        for (staged[0..staged_count]) |entry| self.sent.appendAssumeCapacity(entry);
        self.allocator.free(staged);
        self.next_local_tsn +%= @intCast(fragment_count);
        if (!request.unordered) {
            self.outbound_stream_sequences[request.stream_id] +%= 1;
        }
        self.data_sent += fragment_count;
        return .{ .packets = packets };
    }

    pub fn handlePacket(
        self: *SctpDataEndpoint,
        input: []const u8,
    ) Error!InboundOutcome {
        try sctp.validatePacket(input);
        const header = try sctp.parseHeader(input);
        if (header.source_port != self.remote_port or
            header.destination_port != self.local_port)
        {
            return error.ProtocolViolation;
        }
        if (header.verification_tag != self.local_verification_tag) {
            return error.InvalidVerificationTag;
        }
        var delivered: std.ArrayListUnmanaged(DeliveredData) = .empty;
        errdefer {
            for (delivered.items) |*item| item.deinit(self.allocator);
            delivered.deinit(self.allocator);
        }
        var outcome: InboundOutcome = .{};
        var iterator = sctp.ChunkIterator.init(input);
        while (try iterator.next()) |chunk| {
            switch (chunk.chunk_type) {
                sctp.chunk_type_data => try self.processDataChunk(
                    chunk,
                    &delivered,
                    &outcome,
                ),
                sctp.chunk_type_sack => try self.processSackChunk(chunk, &outcome),
                else => {},
            }
        }
        outcome.ack_required = self.sack_needed;
        if (delivered.items.len == 0) {
            delivered.deinit(self.allocator);
        } else {
            outcome.delivered = try delivered.toOwnedSlice(self.allocator);
        }
        return outcome;
    }

    pub fn buildSack(self: *SctpDataEndpoint) Error![]u8 {
        var tsns: [maximum_reorder_capacity]u32 = undefined;
        const tsn_count = self.reorder.items.len;
        for (self.reorder.items, 0..) |entry, index| tsns[index] = entry.tsn;
        var index: usize = 1;
        while (index < tsn_count) : (index += 1) {
            const key = tsns[index];
            var cursor = index;
            while (cursor > 0 and
                (tsns[cursor - 1] -% self.peer_cumulative_tsn) >
                    (key -% self.peer_cumulative_tsn)) : (cursor -= 1)
            {
                tsns[cursor] = tsns[cursor - 1];
            }
            tsns[cursor] = key;
        }
        var blocks: [maximum_reorder_capacity]sctp.SackGapAckBlock = undefined;
        var block_count: usize = 0;
        for (tsns[0..tsn_count]) |tsn| {
            const offset_u32 = tsn -% self.peer_cumulative_tsn;
            if (offset_u32 == 0 or offset_u32 > 0xffff) continue;
            const offset: u16 = @intCast(offset_u32);
            if (block_count == 0 or
                offset != blocks[block_count - 1].end +| 1)
            {
                blocks[block_count] = .{ .start = offset, .end = offset };
                block_count += 1;
            } else {
                blocks[block_count - 1].end = offset;
            }
        }
        var duplicates: [maximum_duplicate_tsns]u32 = undefined;
        const duplicate_count = self.duplicate_tsn_count;
        @memcpy(duplicates[0..duplicate_count], self.duplicate_tsns[0..duplicate_count]);
        const sack_chunk = try sctp.encodeSackChunk(self.allocator, .{
            .cumulative_tsn_ack = self.peer_cumulative_tsn,
            .advertised_receiver_window_credit = self.advertised_receiver_window_credit,
            .gap_ack_blocks = blocks[0..block_count],
            .duplicate_tsns = duplicates[0..duplicate_count],
        });
        defer self.allocator.free(sack_chunk);
        const chunks = [_][]const u8{sack_chunk};
        const packet = try sctp.encodePacket(
            self.allocator,
            self.local_port,
            self.remote_port,
            self.remote_verification_tag,
            &chunks,
        );
        self.duplicate_tsn_count = 0;
        self.sack_needed = false;
        return packet;
    }

    pub fn sackNeeded(self: *const SctpDataEndpoint) bool {
        return self.sack_needed;
    }

    pub fn pollRetransmit(
        self: *SctpDataEndpoint,
        now_us: u64,
    ) Error!?OutboundData {
        if (self.options.maximum_retransmits == 0) return null;
        for (self.sent.items) |*entry| {
            if (entry.retransmit_count >= self.options.maximum_retransmits) continue;
            if (now_us < retransmitDeadline(
                entry.sent_at_us,
                self.options.retransmission_timeout_us,
            )) continue;
            const chunks = [_][]const u8{entry.chunk_wire};
            const packet = try sctp.encodePacket(
                self.allocator,
                self.local_port,
                self.remote_port,
                self.remote_verification_tag,
                &chunks,
            );
            entry.retransmit_count += 1;
            entry.sent_at_us = now_us;
            self.retransmissions_sent += 1;
            return .{ .datagram = packet, .tsn = entry.tsn };
        }
        return null;
    }

    pub fn nextRetransmitDeadlineUs(self: *const SctpDataEndpoint) ?u64 {
        if (self.options.maximum_retransmits == 0) return null;
        var earliest: ?u64 = null;
        for (self.sent.items) |entry| {
            if (entry.retransmit_count >= self.options.maximum_retransmits) continue;
            const deadline = retransmitDeadline(
                entry.sent_at_us,
                self.options.retransmission_timeout_us,
            );
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    pub fn stats(self: *const SctpDataEndpoint) Stats {
        return .{
            .sent_chunks = self.data_sent,
            .received_chunks = self.data_received,
            .duplicate_chunks = self.duplicates_received,
            .buffered_out_of_order = self.buffered_out_of_order,
            .dropped_out_of_order = self.dropped_out_of_order,
            .retransmissions_sent = self.retransmissions_sent,
            .sacked_sent_chunks = self.sacked_sent_chunks,
        };
    }

    pub fn lastAssignedTsn(self: *const SctpDataEndpoint) u32 {
        return self.next_local_tsn -% 1;
    }

    fn processDataChunk(
        self: *SctpDataEndpoint,
        chunk: sctp.ChunkView,
        delivered: *std.ArrayListUnmanaged(DeliveredData),
        outcome: *InboundOutcome,
    ) Error!void {
        const data = try sctp.decodeDataChunk(chunk);
        if (data.stream_id >= self.inbound_streams) return error.ProtocolViolation;
        outcome.data_chunks += 1;
        outcome.ack_required = true;
        self.data_received += 1;
        self.sack_needed = true;
        if (self.isDuplicateTsn(data.tsn)) {
            self.recordDuplicateTsn(data.tsn);
            outcome.duplicates += 1;
            self.duplicates_received += 1;
            return;
        }
        if (data.tsn == self.next_expected_remote_tsn) {
            try self.appendDeliveredData(data, delivered, outcome);
            self.peer_cumulative_tsn = data.tsn;
            self.next_expected_remote_tsn +%= 1;
            try self.drainReorder(delivered, outcome);
            return;
        }
        if (tsnAfter(data.tsn, self.next_expected_remote_tsn)) {
            const distance = data.tsn -% self.next_expected_remote_tsn;
            if (distance > 0xffff or
                self.reorder.items.len >= self.options.maximum_reorder_chunks)
            {
                outcome.dropped_out_of_order += 1;
                self.dropped_out_of_order += 1;
                return;
            }
            const owned = try self.allocator.dupe(u8, data.user_data);
            errdefer self.allocator.free(owned);
            try self.reorder.append(self.allocator, .{
                .tsn = data.tsn,
                .flags = data.flags,
                .stream_id = data.stream_id,
                .stream_sequence = data.stream_sequence,
                .ppid = data.ppid,
                .user_data = owned,
            });
            outcome.buffered_out_of_order += 1;
            self.buffered_out_of_order += 1;
            return;
        }
        self.recordDuplicateTsn(data.tsn);
        outcome.duplicates += 1;
        self.duplicates_received += 1;
    }

    fn processSackChunk(
        self: *SctpDataEndpoint,
        chunk: sctp.ChunkView,
        outcome: *InboundOutcome,
    ) Error!void {
        const sack = try sctp.decodeSackChunk(chunk);
        var write_index: usize = 0;
        for (self.sent.items) |entry| {
            var acknowledged = !tsnAfter(entry.tsn, sack.cumulative_tsn_ack);
            if (!acknowledged) {
                var block_index: usize = 0;
                while (block_index < @as(usize, sack.gap_ack_count)) : (block_index += 1) {
                    const block = try sack.gapAckBlock(block_index);
                    const start = sack.cumulative_tsn_ack +% block.start;
                    const end = sack.cumulative_tsn_ack +% block.end;
                    if (!tsnAfter(entry.tsn, end) and !tsnAfter(start, entry.tsn)) {
                        acknowledged = true;
                        break;
                    }
                }
            }
            if (acknowledged) {
                self.allocator.free(entry.chunk_wire);
                outcome.sacked_sent_chunks += 1;
                self.sacked_sent_chunks += 1;
            } else {
                self.sent.items[write_index] = entry;
                write_index += 1;
            }
        }
        self.sent.shrinkRetainingCapacity(write_index);
    }

    fn appendDeliveredData(
        self: *SctpDataEndpoint,
        data: sctp.DataChunk,
        delivered: *std.ArrayListUnmanaged(DeliveredData),
        outcome: *InboundOutcome,
    ) Error!void {
        const owned = try self.allocator.dupe(u8, data.user_data);
        errdefer self.allocator.free(owned);
        try delivered.append(self.allocator, .{
            .tsn = data.tsn,
            .flags = data.flags,
            .stream_id = data.stream_id,
            .stream_sequence = data.stream_sequence,
            .ppid = data.ppid,
            .user_data = owned,
        });
        outcome.delivered_count += 1;
    }

    fn drainReorder(
        self: *SctpDataEndpoint,
        delivered: *std.ArrayListUnmanaged(DeliveredData),
        outcome: *InboundOutcome,
    ) Error!void {
        while (true) {
            var found: ?usize = null;
            for (self.reorder.items, 0..) |entry, index| {
                if (entry.tsn == self.next_expected_remote_tsn) {
                    found = index;
                    break;
                }
            }
            const index = found orelse break;
            const buffered = self.reorder.orderedRemove(index);
            delivered.append(self.allocator, .{
                .tsn = buffered.tsn,
                .flags = buffered.flags,
                .stream_id = buffered.stream_id,
                .stream_sequence = buffered.stream_sequence,
                .ppid = buffered.ppid,
                .user_data = buffered.user_data,
            }) catch |err| {
                self.allocator.free(buffered.user_data);
                return err;
            };
            self.peer_cumulative_tsn = buffered.tsn;
            self.next_expected_remote_tsn +%= 1;
            outcome.delivered_count += 1;
        }
    }

    fn isDuplicateTsn(self: *const SctpDataEndpoint, tsn: u32) bool {
        if (!tsnAfter(tsn, self.peer_cumulative_tsn)) return true;
        for (self.reorder.items) |entry| {
            if (entry.tsn == tsn) return true;
        }
        return false;
    }

    fn recordDuplicateTsn(self: *SctpDataEndpoint, tsn: u32) void {
        for (self.duplicate_tsns[0..self.duplicate_tsn_count]) |existing| {
            if (existing == tsn) return;
        }
        if (self.duplicate_tsn_count >= maximum_duplicate_tsns) return;
        self.duplicate_tsns[self.duplicate_tsn_count] = tsn;
        self.duplicate_tsn_count += 1;
    }
};

fn tsnAfter(first: u32, second: u32) bool {
    const distance = first -% second;
    return distance != 0 and distance < 0x8000_0000;
}

fn retransmitDeadline(sent_at_us: u64, timeout_us: u64) u64 {
    return std.math.add(u64, sent_at_us, timeout_us) catch std.math.maxInt(u64);
}

test "SCTP data endpoint delivers DATA and processes SACK acknowledgements" {
    const allocator = std.testing.allocator;
    var client = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 100,
        .remote_initial_tsn = 200,
    });
    defer client.deinit();
    var server = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .remote_verification_tag = 0x1111_1111,
        .local_initial_tsn = 200,
        .remote_initial_tsn = 100,
    });
    defer server.deinit();

    var sent = try client.sendData(.{
        .stream_id = 3,
        .ppid = sctp.ppid_webrtc_string,
        .user_data = "hello",
    }, 1_000);
    defer sent.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 100), sent.tsn);
    try std.testing.expectEqual(@as(usize, 1), client.sent.items.len);

    var received = try server.handlePacket(sent.datagram);
    defer received.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), received.data_chunks);
    try std.testing.expectEqual(@as(usize, 1), received.delivered.len);
    try std.testing.expect(received.ack_required);
    try std.testing.expectEqual(@as(u32, 100), received.delivered[0].tsn);
    try std.testing.expectEqual(@as(u16, 3), received.delivered[0].stream_id);
    try std.testing.expectEqual(@as(u16, 0), received.delivered[0].stream_sequence);
    try std.testing.expectEqual(sctp.ppid_webrtc_string, received.delivered[0].ppid);
    try std.testing.expectEqualStrings("hello", received.delivered[0].user_data);
    try std.testing.expect(server.sackNeeded());

    const sack = try server.buildSack();
    defer allocator.free(sack);
    try std.testing.expect(!server.sackNeeded());
    var sack_result = try client.handlePacket(sack);
    defer sack_result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), sack_result.sacked_sent_chunks);
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);
}

test "SCTP data endpoint reorders DATA and reports SACK gaps and duplicates" {
    const allocator = std.testing.allocator;
    var client = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 201,
        .remote_initial_tsn = 301,
    });
    defer client.deinit();
    var server = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .remote_verification_tag = 0x1111_1111,
        .local_initial_tsn = 301,
        .remote_initial_tsn = 201,
    });
    defer server.deinit();

    var first = try client.sendData(.{ .stream_id = 0, .ppid = sctp.ppid_webrtc_binary, .user_data = "one" }, 1);
    defer first.deinit(allocator);
    var second = try client.sendData(.{ .stream_id = 0, .ppid = sctp.ppid_webrtc_binary, .user_data = "two" }, 2);
    defer second.deinit(allocator);
    var third = try client.sendData(.{ .stream_id = 0, .ppid = sctp.ppid_webrtc_binary, .user_data = "three" }, 3);
    defer third.deinit(allocator);

    var out_of_order = try server.handlePacket(third.datagram);
    defer out_of_order.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), out_of_order.delivered.len);
    try std.testing.expectEqual(@as(usize, 1), out_of_order.buffered_out_of_order);
    try std.testing.expect(server.sackNeeded());
    const gap_sack = try server.buildSack();
    defer allocator.free(gap_sack);
    var gap_iterator = sctp.ChunkIterator.init(gap_sack);
    const gap_view = (try gap_iterator.next()).?;
    const gap_decoded = try sctp.decodeSackChunk(gap_view);
    try std.testing.expectEqual(@as(u32, 200), gap_decoded.cumulative_tsn_ack);
    try std.testing.expectEqual(@as(u16, 1), gap_decoded.gap_ack_count);
    try std.testing.expectEqual(
        sctp.SackGapAckBlock{ .start = 3, .end = 3 },
        try gap_decoded.gapAckBlock(0),
    );

    var in_order = try server.handlePacket(first.datagram);
    defer in_order.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), in_order.delivered.len);
    try std.testing.expectEqual(@as(u32, 201), in_order.delivered[0].tsn);
    try std.testing.expectEqualStrings("one", in_order.delivered[0].user_data);
    const in_order_sack = try server.buildSack();
    defer allocator.free(in_order_sack);
    var in_order_sack_iterator = sctp.ChunkIterator.init(in_order_sack);
    const in_order_sack_decoded = try sctp.decodeSackChunk(
        (try in_order_sack_iterator.next()).?,
    );
    try std.testing.expectEqual(@as(u32, 201), in_order_sack_decoded.cumulative_tsn_ack);
    try std.testing.expectEqual(
        sctp.SackGapAckBlock{ .start = 2, .end = 2 },
        try in_order_sack_decoded.gapAckBlock(0),
    );
    var gap_ack_result = try client.handlePacket(in_order_sack);
    defer gap_ack_result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), gap_ack_result.sacked_sent_chunks);
    try std.testing.expectEqual(@as(usize, 1), client.sent.items.len);

    var middle = try server.handlePacket(second.datagram);
    defer middle.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), middle.delivered.len);
    try std.testing.expectEqual(@as(u32, 202), middle.delivered[0].tsn);
    try std.testing.expectEqualStrings("two", middle.delivered[0].user_data);
    try std.testing.expectEqual(@as(u32, 203), middle.delivered[1].tsn);
    try std.testing.expectEqualStrings("three", middle.delivered[1].user_data);

    var duplicate_after_delivery = try server.handlePacket(third.datagram);
    defer duplicate_after_delivery.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), duplicate_after_delivery.duplicates);
    const duplicate_sack = try server.buildSack();
    defer allocator.free(duplicate_sack);
    var duplicate_iterator = sctp.ChunkIterator.init(duplicate_sack);
    const duplicate_decoded = try sctp.decodeSackChunk(
        (try duplicate_iterator.next()).?,
    );
    try std.testing.expectEqual(@as(u16, 1), duplicate_decoded.duplicate_tsn_count);
    try std.testing.expectEqual(@as(u32, 203), try duplicate_decoded.duplicateTsn(0));
    var final_sack_result = try client.handlePacket(duplicate_sack);
    defer final_sack_result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), final_sack_result.sacked_sent_chunks);
    try std.testing.expectEqual(@as(usize, 0), client.sent.items.len);
}

test "SCTP data endpoint retransmits unacknowledged DATA on timeout" {
    const allocator = std.testing.allocator;
    var client = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 500,
        .remote_initial_tsn = 600,
        .options = .{
            .maximum_sent_chunks = 4,
            .retransmission_timeout_us = 100_000,
            .maximum_retransmits = 2,
        },
    });
    defer client.deinit();
    var sent = try client.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_string,
        .user_data = "retry",
    }, 1_000);
    defer sent.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 101_000), client.nextRetransmitDeadlineUs());
    try std.testing.expect((try client.pollRetransmit(100_999)) == null);

    var first_retry = (try client.pollRetransmit(101_000)).?;
    defer first_retry.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 500), first_retry.tsn);
    try std.testing.expectEqual(@as(?u64, 201_000), client.nextRetransmitDeadlineUs());
    try std.testing.expect((try client.pollRetransmit(101_000)) == null);

    var second_retry = (try client.pollRetransmit(201_000)).?;
    defer second_retry.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 500), second_retry.tsn);
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);
    try std.testing.expect((try client.pollRetransmit(1_000_000)) == null);
    try std.testing.expectEqual(@as(u64, 2), client.stats().retransmissions_sent);
}

test "SCTP data endpoint enforces queue and stream bounds" {
    const allocator = std.testing.allocator;
    var endpoint = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 700,
        .remote_initial_tsn = 800,
        .outbound_streams = 2,
        .inbound_streams = 2,
        .options = .{
            .maximum_sent_chunks = 1,
            .maximum_reorder_chunks = 1,
        },
    });
    defer endpoint.deinit();
    try std.testing.expectError(
        error.InvalidArgument,
        endpoint.sendData(.{
            .stream_id = 2,
            .ppid = sctp.ppid_webrtc_binary,
            .user_data = "bad",
        }, 1),
    );
    var first = try endpoint.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "first",
    }, 1);
    defer first.deinit(allocator);
    try std.testing.expectError(
        error.OutOfCapacity,
        endpoint.sendData(.{
            .stream_id = 0,
            .ppid = sctp.ppid_webrtc_binary,
            .user_data = "second",
        }, 2),
    );

    var peer = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .remote_verification_tag = 0x1111_1111,
        .local_initial_tsn = 800,
        .remote_initial_tsn = 700,
        .options = .{
            .maximum_reorder_chunks = 1,
        },
    });
    defer peer.deinit();
    var skipped = try peer.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "skip",
    }, 1);
    defer skipped.deinit(allocator);
    var future = try peer.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "future",
    }, 2);
    defer future.deinit(allocator);
    var future2 = try peer.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "future2",
    }, 3);
    defer future2.deinit(allocator);

    var outcome = try endpoint.handlePacket(future2.datagram);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), outcome.buffered_out_of_order);
    var dropped = try endpoint.handlePacket(future.datagram);
    defer dropped.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), dropped.dropped_out_of_order);
    var bad_vtag = try allocator.dupe(u8, skipped.datagram);
    defer allocator.free(bad_vtag);
    std.mem.writeInt(u32, bad_vtag[4..8], 0xdead_beef, .big);
    const checksum = try sctp.computeChecksum(bad_vtag);
    std.mem.writeInt(u32, bad_vtag[8..12], checksum, .little);
    try std.testing.expectError(
        error.InvalidVerificationTag,
        endpoint.handlePacket(bad_vtag),
    );
}

test "SCTP data endpoint fragments and reassembles ordered messages" {
    const allocator = std.testing.allocator;
    var client = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 100,
        .remote_initial_tsn = 200,
    });
    defer client.deinit();
    var server = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5001,
        .remote_port = 5000,
        .local_verification_tag = 0x2222_2222,
        .remote_verification_tag = 0x1111_1111,
        .local_initial_tsn = 200,
        .remote_initial_tsn = 100,
    });
    defer server.deinit();
    var assembler = try SctpMessageAssembler.init(allocator, .{
        .maximum_message_bytes = 1024,
        .maximum_streams = 4,
        .maximum_fragments_per_message = 8,
    });
    defer assembler.deinit();

    var sent = try client.sendMessage(.{
        .stream_id = 2,
        .ppid = sctp.ppid_webrtc_string,
        .user_data = "abcdefghij",
        .maximum_fragment_bytes = 4,
    }, 1_000);
    defer sent.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), sent.packets.len);

    var completed: ?ReassembledMessage = null;
    for (sent.packets, 0..) |packet, index| {
        try std.testing.expectEqual(@as(u32, 100 + @as(u32, @intCast(index))), packet.tsn);
        var iterator = sctp.ChunkIterator.init(packet.datagram);
        const chunk = try sctp.decodeDataChunk((try iterator.next()).?);
        try std.testing.expectEqual(@as(u16, 2), chunk.stream_id);
        try std.testing.expectEqual(@as(u16, 0), chunk.stream_sequence);
        try std.testing.expectEqual(sctp.ppid_webrtc_string, chunk.ppid);
        if (index == 0) {
            try std.testing.expectEqual(
                sctp.data_flag_begin,
                chunk.flags & (sctp.data_flag_begin | sctp.data_flag_end),
            );
        } else if (index == 1) {
            try std.testing.expectEqual(
                @as(u8, 0),
                chunk.flags & (sctp.data_flag_begin | sctp.data_flag_end),
            );
        } else {
            try std.testing.expectEqual(
                sctp.data_flag_end,
                chunk.flags & (sctp.data_flag_begin | sctp.data_flag_end),
            );
        }
        var outcome = try server.handlePacket(packet.datagram);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), outcome.delivered.len);
        const message = try assembler.push(&outcome.delivered[0]);
        if (index < 2) {
            try std.testing.expect(message == null);
        } else {
            completed = message;
        }
    }
    var message = completed.?;
    defer message.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 2), message.stream_id);
    try std.testing.expectEqual(@as(u16, 0), message.stream_sequence);
    try std.testing.expectEqual(sctp.ppid_webrtc_string, message.ppid);
    try std.testing.expectEqualStrings("abcdefghij", message.user_data);
    try std.testing.expectEqual(@as(usize, 0), assembler.activeAssemblyCount());
}

test "SCTP unordered fragments keep U flag and zero stream sequence" {
    const allocator = std.testing.allocator;
    var endpoint = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 300,
        .remote_initial_tsn = 400,
    });
    defer endpoint.deinit();
    var unordered = try endpoint.sendMessage(.{
        .stream_id = 1,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "12345678",
        .unordered = true,
        .maximum_fragment_bytes = 3,
    }, 1);
    defer unordered.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), unordered.packets.len);
    for (unordered.packets) |packet| {
        var iterator = sctp.ChunkIterator.init(packet.datagram);
        const chunk = try sctp.decodeDataChunk((try iterator.next()).?);
        try std.testing.expect((chunk.flags & sctp.data_flag_unordered) != 0);
        try std.testing.expectEqual(@as(u16, 0), chunk.stream_sequence);
    }

    var ordered = try endpoint.sendData(.{
        .stream_id = 1,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "x",
    }, 2);
    defer ordered.deinit(allocator);
    var ordered_iterator = sctp.ChunkIterator.init(ordered.datagram);
    const ordered_chunk = try sctp.decodeDataChunk((try ordered_iterator.next()).?);
    try std.testing.expectEqual(@as(u16, 0), ordered_chunk.stream_sequence);
    try std.testing.expect((ordered_chunk.flags & sctp.data_flag_unordered) == 0);
}

test "SCTP sendMessage capacity rejection is atomic" {
    const allocator = std.testing.allocator;
    var endpoint = try SctpDataEndpoint.init(allocator, .{
        .local_port = 5000,
        .remote_port = 5001,
        .local_verification_tag = 0x1111_1111,
        .remote_verification_tag = 0x2222_2222,
        .local_initial_tsn = 400,
        .remote_initial_tsn = 500,
        .options = .{
            .maximum_sent_chunks = 2,
        },
    });
    defer endpoint.deinit();
    try std.testing.expectError(
        error.OutOfCapacity,
        endpoint.sendMessage(.{
            .stream_id = 0,
            .ppid = sctp.ppid_webrtc_binary,
            .user_data = "abcdefghij",
            .maximum_fragment_bytes = 4,
        }, 1),
    );
    try std.testing.expectEqual(@as(usize, 0), endpoint.sent.items.len);
    try std.testing.expectEqual(@as(u64, 0), endpoint.stats().sent_chunks);
    try std.testing.expectEqual(@as(u32, 400), endpoint.next_local_tsn);
    var next = try endpoint.sendData(.{
        .stream_id = 0,
        .ppid = sctp.ppid_webrtc_binary,
        .user_data = "ok",
    }, 2);
    defer next.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 400), next.tsn);
}

test "SCTP message assembler rejects malformed and oversized fragments" {
    const allocator = std.testing.allocator;
    var assembler = try SctpMessageAssembler.init(allocator, .{
        .maximum_message_bytes = 8,
        .maximum_streams = 2,
        .maximum_fragments_per_message = 3,
    });
    defer assembler.deinit();

    try std.testing.expectError(
        error.ProtocolViolation,
        pushTestChunk(&assembler, allocator, 0, 0, 0, sctp.ppid_webrtc_binary, "bad"),
    );
    try std.testing.expect(
        (try pushTestChunk(
            &assembler,
            allocator,
            sctp.data_flag_begin,
            0,
            0,
            sctp.ppid_webrtc_binary,
            "abc",
        )) == null,
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        pushTestChunk(
            &assembler,
            allocator,
            sctp.data_flag_end,
            0,
            0,
            sctp.ppid_webrtc_string,
            "d",
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), assembler.activeAssemblyCount());

    _ = try pushTestChunk(
        &assembler,
        allocator,
        sctp.data_flag_begin,
        0,
        0,
        sctp.ppid_webrtc_binary,
        "abcd",
    );
    _ = try pushTestChunk(
        &assembler,
        allocator,
        0,
        0,
        0,
        sctp.ppid_webrtc_binary,
        "efgh",
    );
    try std.testing.expectError(
        error.PacketTooLarge,
        pushTestChunk(
            &assembler,
            allocator,
            sctp.data_flag_end,
            0,
            0,
            sctp.ppid_webrtc_binary,
            "i",
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), assembler.activeAssemblyCount());

    var fragment_limited = try SctpMessageAssembler.init(allocator, .{
        .maximum_message_bytes = 8,
        .maximum_streams = 2,
        .maximum_fragments_per_message = 2,
    });
    defer fragment_limited.deinit();
    _ = try pushTestChunk(
        &fragment_limited,
        allocator,
        sctp.data_flag_begin,
        0,
        0,
        sctp.ppid_webrtc_binary,
        "a",
    );
    _ = try pushTestChunk(
        &fragment_limited,
        allocator,
        0,
        0,
        0,
        sctp.ppid_webrtc_binary,
        "b",
    );
    try std.testing.expectError(
        error.PacketTooLarge,
        pushTestChunk(
            &fragment_limited,
            allocator,
            sctp.data_flag_end,
            0,
            0,
            sctp.ppid_webrtc_binary,
            "c",
        ),
    );

    var stream_limited = try SctpMessageAssembler.init(allocator, .{
        .maximum_message_bytes = 8,
        .maximum_streams = 1,
        .maximum_fragments_per_message = 3,
    });
    defer stream_limited.deinit();
    _ = try pushTestChunk(
        &stream_limited,
        allocator,
        sctp.data_flag_begin,
        0,
        0,
        sctp.ppid_webrtc_binary,
        "a",
    );
    try std.testing.expectError(
        error.OutOfCapacity,
        pushTestChunk(
            &stream_limited,
            allocator,
            sctp.data_flag_begin,
            1,
            0,
            sctp.ppid_webrtc_binary,
            "b",
        ),
    );

    var complete = (try pushTestChunk(
        &assembler,
        allocator,
        sctp.data_flag_begin | sctp.data_flag_end,
        1,
        3,
        sctp.ppid_webrtc_string,
        "ok",
    )).?;
    defer complete.deinit(allocator);
    try std.testing.expectEqualStrings("ok", complete.user_data);
    try std.testing.expectEqual(@as(u16, 3), complete.stream_sequence);
}

fn pushTestChunk(
    assembler: *SctpMessageAssembler,
    allocator: std.mem.Allocator,
    flags: u8,
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    data: []const u8,
) Error!?ReassembledMessage {
    var chunk: DeliveredData = .{
        .tsn = 1,
        .flags = flags,
        .stream_id = stream_id,
        .stream_sequence = stream_sequence,
        .ppid = ppid,
        .user_data = try allocator.dupe(u8, data),
    };
    defer chunk.deinit(allocator);
    return assembler.push(&chunk);
}
