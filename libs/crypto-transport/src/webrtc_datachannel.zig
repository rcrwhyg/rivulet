const std = @import("std");
const sctp = @import("webrtc_sctp.zig");
const sctp_data = @import("webrtc_sctp_data.zig");
const dcep = @import("webrtc_dcep.zig");

/// Sans-I/O WebRTC DataChannel session core composing SCTP association
/// establishment, DATA/SACK delivery, user-message fragmentation/reassembly
/// and DCEP channel establishment. Socket I/O, DTLS framing and event-loop
/// timers remain adapter concerns.
pub const Error = sctp.SctpError || dcep.DcepError;

pub const Config = struct {
    association: sctp.AssociationConfig,
    dtls_role: dcep.DtlsRole,
    data_options: sctp_data.Options = .{},
    maximum_channels: usize = 64,
    assembler_options: sctp_data.MessageAssemblerOptions = .{},
    maximum_fragment_bytes: usize = sctp_data.max_fragment_payload,

    pub fn validate(self: *const Config) Error!void {
        try self.association.validate();
        const dcep_options: dcep.ManagerOptions = .{
            .local_role = self.dtls_role,
            .maximum_channels = self.maximum_channels,
        };
        try dcep_options.validate();
        try self.data_options.validate();
        try self.assembler_options.validate();
        if (self.maximum_fragment_bytes == 0 or
            self.maximum_fragment_bytes > sctp_data.max_fragment_payload)
        {
            return error.InvalidArgument;
        }
    }
};

pub const MessageKind = enum(u8) {
    string,
    binary,
};

pub const SendMessageRequest = struct {
    stream_id: u16,
    kind: MessageKind,
    user_data: []const u8,
    immediate_sack: bool = false,
    maximum_fragment_bytes: usize = sctp_data.max_fragment_payload,
};

pub const OpenChannelOutcome = struct {
    stream_id: u16,
    data: sctp_data.OutboundData,

    pub fn deinit(self: *OpenChannelOutcome, allocator: std.mem.Allocator) void {
        self.data.deinit(allocator);
        self.* = undefined;
    }
};

pub const CloseChannelOutcome = struct {
    stream_id: u16,
    request_sequence: u32,
    datagram: []u8,

    pub fn deinit(self: *CloseChannelOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const ReceivedMessage = struct {
    stream_id: u16,
    stream_sequence: u16,
    ppid: u32,
    user_data: []u8,

    pub fn deinit(self: *ReceivedMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.user_data);
        self.* = undefined;
    }
};

pub const Stats = struct {
    established: bool,
    channels: usize,
    sent_chunks: u64 = 0,
    received_chunks: u64 = 0,
    duplicate_chunks: u64 = 0,
    buffered_out_of_order: u64 = 0,
    dropped_out_of_order: u64 = 0,
    retransmissions_sent: u64 = 0,
    reconfig_retransmissions_sent: u64 = 0,
    sacked_sent_chunks: u64 = 0,
    messages_sent: u64 = 0,
    messages_received: u64 = 0,
};

pub const SessionOutcome = struct {
    datagrams: [][]u8 = &.{},
    received: []ReceivedMessage = &.{},
    closed_streams: []u16 = &.{},
    handshake_completed: bool = false,
    established: bool = false,
    data_chunks: usize = 0,
    duplicates: usize = 0,
    buffered_out_of_order: usize = 0,
    dropped_out_of_order: usize = 0,
    sacked_sent_chunks: usize = 0,
    close_failures: usize = 0,

    pub fn deinit(self: *SessionOutcome, allocator: std.mem.Allocator) void {
        for (self.datagrams) |bytes| allocator.free(bytes);
        if (self.datagrams.len != 0) allocator.free(self.datagrams);
        for (self.received) |*message| message.deinit(allocator);
        if (self.received.len != 0) allocator.free(self.received);
        if (self.closed_streams.len != 0) allocator.free(self.closed_streams);
        self.* = undefined;
    }
};

const PendingClose = struct {
    stream_id: u16,
    request_sequence: u32,
};

const PendingReconfiguration = struct {
    request_sequence: u32,
    datagram: []u8,
    sent_at_us: u64,
    retransmissions: u8 = 0,
};

pub const DataChannelSession = struct {
    allocator: std.mem.Allocator,
    config: Config,
    association: sctp.Association,
    dcep: dcep.DcepManager,
    assembler: sctp_data.SctpMessageAssembler,
    data_endpoint: ?sctp_data.SctpDataEndpoint = null,
    next_reconfig_sequence: u32,
    last_received_reconfig_sequence: u32 = 0,
    pending_closes: std.ArrayListUnmanaged(PendingClose) = .empty,
    pending_reconfigurations: std.ArrayListUnmanaged(PendingReconfiguration) = .empty,
    reconfig_retransmissions_sent: u64 = 0,
    messages_sent: u64 = 0,
    messages_received: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) Error!DataChannelSession {
        try config.validate();
        var association = try sctp.Association.init(allocator, config.association);
        errdefer association.deinit();
        var manager = try dcep.DcepManager.init(allocator, .{
            .local_role = config.dtls_role,
            .maximum_channels = config.maximum_channels,
        });
        errdefer manager.deinit();
        var assembler = try sctp_data.SctpMessageAssembler.init(
            allocator,
            config.assembler_options,
        );
        errdefer assembler.deinit();
        return .{
            .allocator = allocator,
            .config = config,
            .association = association,
            .dcep = manager,
            .assembler = assembler,
            .next_reconfig_sequence = config.association.local_initial_tsn,
        };
    }

    pub fn deinit(self: *DataChannelSession) void {
        for (self.pending_reconfigurations.items) |pending| {
            self.allocator.free(pending.datagram);
        }
        self.pending_reconfigurations.deinit(self.allocator);
        self.pending_closes.deinit(self.allocator);
        if (self.data_endpoint) |*endpoint| endpoint.deinit();
        self.assembler.deinit();
        self.dcep.deinit();
        self.association.deinit();
        self.* = undefined;
    }

    pub fn start(self: *DataChannelSession) Error!SessionOutcome {
        var association_outcome = try self.association.start();
        defer association_outcome.deinit(self.allocator);
        var outcome: SessionOutcome = .{};
        if (association_outcome.datagram) |bytes| {
            const datagrams = try self.allocator.alloc([]u8, 1);
            datagrams[0] = bytes;
            association_outcome.datagram = null;
            outcome.datagrams = datagrams;
        }
        outcome.established = self.association.state == .established;
        return outcome;
    }

    pub fn handlePacket(
        self: *DataChannelSession,
        input: []const u8,
        now_us: u64,
    ) Error!SessionOutcome {
        if (self.association.state != .established) {
            return self.handleHandshakePacket(input);
        }
        return self.handleDataPacket(input, now_us);
    }

    pub fn openChannel(
        self: *DataChannelSession,
        message: dcep.OpenMessage,
        now_us: u64,
    ) Error!OpenChannelOutcome {
        if (self.data_endpoint == null) return error.InvalidState;
        var opened = try self.dcep.openChannel(message);
        const stream_id = opened.stream_id;
        errdefer {
            _ = self.dcep.closeChannel(stream_id);
            opened.deinit(self.allocator);
        }
        const sent = try self.data_endpoint.?.sendData(.{
            .stream_id = stream_id,
            .ppid = dcep.ppid_webrtc_dcep,
            .user_data = opened.message,
        }, now_us);
        opened.deinit(self.allocator);
        return .{ .stream_id = stream_id, .data = sent };
    }

    pub fn sendMessage(
        self: *DataChannelSession,
        request: SendMessageRequest,
        now_us: u64,
    ) Error!sctp_data.SendMessageOutcome {
        if (self.data_endpoint == null) return error.InvalidState;
        const channel_entry = self.dcep.channel(request.stream_id) orelse
            return error.ProtocolViolation;
        if (channel_entry.state == .closing) return error.InvalidState;
        const ppid: u32 = switch (request.kind) {
            .string => if (request.user_data.len == 0)
                sctp.ppid_webrtc_string_empty
            else
                sctp.ppid_webrtc_string,
            .binary => if (request.user_data.len == 0)
                sctp.ppid_webrtc_binary_empty
            else
                sctp.ppid_webrtc_binary,
        };
        const unordered = if (channel_entry.state == .opening)
            false
        else
            channel_entry.channel_type.isUnordered();
        const outcome = try self.data_endpoint.?.sendMessage(.{
            .stream_id = request.stream_id,
            .ppid = ppid,
            .user_data = request.user_data,
            .unordered = unordered,
            .immediate_sack = request.immediate_sack,
            .maximum_fragment_bytes = request.maximum_fragment_bytes,
        }, now_us);
        self.messages_sent += 1;
        return outcome;
    }

    pub fn closeChannel(
        self: *DataChannelSession,
        stream_id: u16,
        now_us: u64,
    ) Error!CloseChannelOutcome {
        if (self.data_endpoint == null) return error.InvalidState;
        const channel_entry = self.dcep.channel(stream_id) orelse
            return error.ProtocolViolation;
        if (channel_entry.state != .open) return error.InvalidState;
        try self.dcep.markClosing(stream_id);
        var rollback_open = true;
        errdefer if (rollback_open) self.dcep.reopen(stream_id) catch {};

        const request_sequence = self.next_reconfig_sequence;
        const stream_list = [_]u16{stream_id};
        const parameters = [_]sctp.ReconfigParameter{.{
            .outgoing_ssn_reset = .{
                .request_sequence = request_sequence,
                .response_sequence = self.last_received_reconfig_sequence,
                .sender_last_tsn = self.data_endpoint.?.lastAssignedTsn(),
                .streams = &stream_list,
            },
        }};
        const datagram = try self.encodeReconfigDatagram(&parameters);
        errdefer self.allocator.free(datagram);
        const pending_close_count = self.pending_closes.items.len;
        try self.pending_closes.append(self.allocator, .{
            .stream_id = stream_id,
            .request_sequence = request_sequence,
        });
        errdefer self.pending_closes.shrinkRetainingCapacity(pending_close_count);
        try self.registerPendingReconfiguration(
            request_sequence,
            datagram,
            now_us,
        );
        self.next_reconfig_sequence +%= 1;
        rollback_open = false;
        return .{
            .stream_id = stream_id,
            .request_sequence = request_sequence,
            .datagram = datagram,
        };
    }

    pub fn pollRetransmit(
        self: *DataChannelSession,
        now_us: u64,
    ) Error!?sctp_data.OutboundData {
        if (self.data_endpoint) |*endpoint| {
            if (try endpoint.pollRetransmit(now_us)) |data| return data;
        }
        for (self.pending_reconfigurations.items) |*pending| {
            const deadline = self.reconfigurationDeadline(pending) orelse
                continue;
            if (now_us < deadline) continue;
            const datagram = try self.allocator.dupe(u8, pending.datagram);
            pending.retransmissions += 1;
            pending.sent_at_us = now_us;
            self.reconfig_retransmissions_sent += 1;
            return .{
                .datagram = datagram,
                .tsn = 0,
            };
        }
        return null;
    }

    pub fn nextRetransmitDeadlineUs(self: *const DataChannelSession) ?u64 {
        var earliest: ?u64 = null;
        if (self.data_endpoint) |*endpoint| {
            earliest = endpoint.nextRetransmitDeadlineUs();
        }
        for (self.pending_reconfigurations.items) |*pending| {
            const deadline = self.reconfigurationDeadline(pending) orelse
                continue;
            if (earliest == null or deadline < earliest.?) {
                earliest = deadline;
            }
        }
        return earliest;
    }

    pub fn channel(self: *const DataChannelSession, stream_id: u16) ?*const dcep.Channel {
        return self.dcep.channel(stream_id);
    }

    pub fn channelCount(self: *const DataChannelSession) usize {
        return self.dcep.channelCount();
    }

    pub fn isEstablished(self: *const DataChannelSession) bool {
        return self.association.state == .established;
    }

    pub fn stats(self: *const DataChannelSession) Stats {
        var result: Stats = .{
            .established = self.isEstablished(),
            .channels = self.channelCount(),
            .messages_sent = self.messages_sent,
            .messages_received = self.messages_received,
        };
        if (self.data_endpoint) |*endpoint| {
            const endpoint_stats = endpoint.stats();
            result.sent_chunks = endpoint_stats.sent_chunks;
            result.received_chunks = endpoint_stats.received_chunks;
            result.duplicate_chunks = endpoint_stats.duplicate_chunks;
            result.buffered_out_of_order = endpoint_stats.buffered_out_of_order;
            result.dropped_out_of_order = endpoint_stats.dropped_out_of_order;
            result.retransmissions_sent = endpoint_stats.retransmissions_sent;
            result.reconfig_retransmissions_sent =
                self.reconfig_retransmissions_sent;
            result.sacked_sent_chunks = endpoint_stats.sacked_sent_chunks;
        }
        return result;
    }

    fn handleHandshakePacket(
        self: *DataChannelSession,
        input: []const u8,
    ) Error!SessionOutcome {
        var association_outcome = try self.association.handlePacket(
            self.allocator,
            input,
        );
        defer association_outcome.deinit(self.allocator);
        var outcome: SessionOutcome = .{
            .handshake_completed = association_outcome.completed,
        };
        errdefer if (outcome.datagrams.len != 0) {
            for (outcome.datagrams) |bytes| self.allocator.free(bytes);
            self.allocator.free(outcome.datagrams);
        };
        if (association_outcome.datagram) |bytes| {
            const datagrams = try self.allocator.alloc([]u8, 1);
            datagrams[0] = bytes;
            association_outcome.datagram = null;
            outcome.datagrams = datagrams;
        }
        if (self.association.state == .established and self.data_endpoint == null) {
            const data_config = try sctp_data.Config.fromAssociation(
                &self.association,
                self.config.data_options,
            );
            self.last_received_reconfig_sequence = self.association.remote_initial_tsn -% 1;
            self.data_endpoint = try sctp_data.SctpDataEndpoint.init(
                self.allocator,
                data_config,
            );
        }
        outcome.established = self.association.state == .established;
        return outcome;
    }

    fn handleDataPacket(
        self: *DataChannelSession,
        input: []const u8,
        now_us: u64,
    ) Error!SessionOutcome {
        var inbound = try self.data_endpoint.?.handlePacket(input);
        defer inbound.deinit(self.allocator);
        var outcome: SessionOutcome = .{
            .established = true,
            .data_chunks = inbound.data_chunks,
            .duplicates = inbound.duplicates,
            .buffered_out_of_order = inbound.buffered_out_of_order,
            .dropped_out_of_order = inbound.dropped_out_of_order,
            .sacked_sent_chunks = inbound.sacked_sent_chunks,
        };
        var datagrams: std.ArrayListUnmanaged([]u8) = .empty;
        var received: std.ArrayListUnmanaged(ReceivedMessage) = .empty;
        var closed_streams: std.ArrayListUnmanaged(u16) = .empty;
        var delivered_messages: u64 = 0;
        var committed = false;
        defer if (!committed) {
            for (datagrams.items) |bytes| self.allocator.free(bytes);
            datagrams.deinit(self.allocator);
            for (received.items) |*message| message.deinit(self.allocator);
            received.deinit(self.allocator);
            closed_streams.deinit(self.allocator);
        };

        if (self.data_endpoint.?.sackNeeded()) {
            const sack = try self.data_endpoint.?.buildSack();
            datagrams.append(self.allocator, sack) catch |err| {
                self.allocator.free(sack);
                return err;
            };
        }
        for (inbound.delivered) |*chunk| {
            const maybe_message = try self.assembler.push(chunk);
            if (maybe_message == null) continue;
            var message = maybe_message.?;
            var message_owned = true;
            defer if (message_owned) message.deinit(self.allocator);
            if (message.ppid == dcep.ppid_webrtc_dcep) {
                var dcep_outcome = try self.dcep.handleMessage(
                    message.stream_id,
                    message.user_data,
                );
                defer dcep_outcome.deinit(self.allocator);
                switch (dcep_outcome) {
                    .acknowledged => {},
                    .opened => |opened| {
                        const ack_sent = try self.data_endpoint.?.sendData(.{
                            .stream_id = message.stream_id,
                            .ppid = dcep.ppid_webrtc_dcep,
                            .user_data = opened.ack_message,
                        }, now_us);
                        datagrams.append(self.allocator, ack_sent.datagram) catch |err| {
                            self.allocator.free(ack_sent.datagram);
                            return err;
                        };
                    },
                }
                continue;
            }
            try self.dcep.markOpen(message.stream_id);
            received.append(self.allocator, .{
                .stream_id = message.stream_id,
                .stream_sequence = message.stream_sequence,
                .ppid = message.ppid,
                .user_data = message.user_data,
            }) catch |err| return err;
            delivered_messages += 1;
            message_owned = false;
        }
        var reconfig_iterator = sctp.ChunkIterator.init(input);
        while (try reconfig_iterator.next()) |chunk| {
            if (chunk.chunk_type != sctp.chunk_type_reconfig) continue;
            try self.handleReconfigChunk(
                chunk,
                &datagrams,
                &closed_streams,
                &outcome,
                now_us,
            );
        }

        if (datagrams.items.len == 0) {
            datagrams.deinit(self.allocator);
            datagrams = .empty;
        } else {
            outcome.datagrams = try datagrams.toOwnedSlice(self.allocator);
        }
        if (received.items.len == 0) {
            received.deinit(self.allocator);
            received = .empty;
        } else {
            outcome.received = received.toOwnedSlice(self.allocator) catch |err| {
                self.freeOwnedDatagrams(outcome.datagrams);
                return err;
            };
        }
        if (closed_streams.items.len == 0) {
            closed_streams.deinit(self.allocator);
            closed_streams = .empty;
        } else {
            outcome.closed_streams = closed_streams.toOwnedSlice(self.allocator) catch |err| {
                self.freeOwnedDatagrams(outcome.datagrams);
                self.freeOwnedReceived(outcome.received);
                return err;
            };
        }
        committed = true;
        self.messages_received += delivered_messages;
        return outcome;
    }

    fn handleReconfigChunk(
        self: *DataChannelSession,
        chunk: sctp.ChunkView,
        datagrams: *std.ArrayListUnmanaged([]u8),
        closed_streams: *std.ArrayListUnmanaged(u16),
        outcome: *SessionOutcome,
        now_us: u64,
    ) Error!void {
        const decoded = try sctp.decodeReconfigChunk(chunk);
        for (decoded.slice()) |parameter| {
            switch (parameter) {
                .outgoing_ssn_reset => |request| {
                    try self.handlePeerOutgoingReset(
                        request,
                        datagrams,
                        now_us,
                    );
                },
                .response => |response| {
                    try self.handleReconfigResponse(
                        response,
                        closed_streams,
                        outcome,
                        now_us,
                    );
                },
                .incoming_ssn_reset => |request| {
                    try self.handlePeerIncomingReset(
                        request,
                        datagrams,
                        now_us,
                    );
                },
                .ssn_tsn_reset => |request| {
                    try self.sendReconfigDenied(request.request_sequence, datagrams);
                },
                .add_outgoing_streams => |request| {
                    try self.sendReconfigDenied(request.request_sequence, datagrams);
                },
                .add_incoming_streams => |request| {
                    try self.sendReconfigDenied(request.request_sequence, datagrams);
                },
            }
        }
    }

    fn handlePeerOutgoingReset(
        self: *DataChannelSession,
        request: sctp.OutgoingSsnResetView,
        datagrams: *std.ArrayListUnmanaged([]u8),
        now_us: u64,
    ) Error!void {
        var requested_streams: [dcep.maximum_channels_limit]u16 = undefined;
        var requested_count: usize = 0;
        if (request.streams.count() == 0) {
            var index: usize = 0;
            while (index < self.dcep.channelCount()) : (index += 1) {
                const channel_entry = self.dcep.channelAt(index) orelse continue;
                requested_streams[requested_count] = channel_entry.stream_id;
                requested_count += 1;
            }
        } else {
            var index: usize = 0;
            while (index < request.streams.count()) : (index += 1) {
                const stream_id = try request.streams.at(index);
                if (!containsStreamId(requested_streams[0..requested_count], stream_id)) {
                    requested_streams[requested_count] = stream_id;
                    requested_count += 1;
                }
            }
        }

        var reset_streams: [dcep.maximum_channels_limit]u16 = undefined;
        var reset_count: usize = 0;
        var any_channel = false;
        for (requested_streams[0..requested_count]) |stream_id| {
            const channel_entry = self.dcep.channel(stream_id) orelse continue;
            any_channel = true;
            if (channel_entry.state == .closing) continue;
            reset_streams[reset_count] = stream_id;
            reset_count += 1;
        }
        self.last_received_reconfig_sequence = request.request_sequence;
        if (reset_count == 0) {
            const response = [_]sctp.ReconfigParameter{.{
                .response = .{
                    .response_sequence = request.request_sequence,
                    .result = if (any_channel)
                        .success_performed
                    else
                        .success_nothing_to_do,
                },
            }};
            const datagram = try self.encodeReconfigDatagram(&response);
            datagrams.append(self.allocator, datagram) catch |err| {
                self.allocator.free(datagram);
                return err;
            };
            return;
        }

        try self.pending_closes.ensureUnusedCapacity(self.allocator, reset_count);
        const request_sequence = self.next_reconfig_sequence;
        const parameters = [_]sctp.ReconfigParameter{
            .{ .response = .{
                .response_sequence = request.request_sequence,
                .result = .success_performed,
            } },
            .{ .outgoing_ssn_reset = .{
                .request_sequence = request_sequence,
                .response_sequence = request.request_sequence,
                .sender_last_tsn = self.data_endpoint.?.lastAssignedTsn(),
                .streams = reset_streams[0..reset_count],
            } },
        };
        const datagram = try self.encodeReconfigDatagram(&parameters);
        for (reset_streams[0..reset_count]) |stream_id| {
            self.dcep.markClosing(stream_id) catch |err| {
                self.allocator.free(datagram);
                return err;
            };
            self.pending_closes.appendAssumeCapacity(.{
                .stream_id = stream_id,
                .request_sequence = request_sequence,
            });
        }
        self.next_reconfig_sequence +%= 1;
        const datagram_index = datagrams.items.len;
        try datagrams.append(self.allocator, datagram);
        try self.registerPendingReconfiguration(
            request_sequence,
            datagrams.items[datagram_index],
            now_us,
        );
    }

    fn handlePeerIncomingReset(
        self: *DataChannelSession,
        request: sctp.IncomingSsnResetView,
        datagrams: *std.ArrayListUnmanaged([]u8),
        now_us: u64,
    ) Error!void {
        var requested_streams: [dcep.maximum_channels_limit]u16 = undefined;
        var requested_count: usize = 0;
        if (request.streams.count() == 0) {
            var index: usize = 0;
            while (index < self.dcep.channelCount()) : (index += 1) {
                const channel_entry = self.dcep.channelAt(index) orelse continue;
                requested_streams[requested_count] = channel_entry.stream_id;
                requested_count += 1;
            }
        } else {
            var index: usize = 0;
            while (index < request.streams.count()) : (index += 1) {
                const stream_id = try request.streams.at(index);
                if (!containsStreamId(requested_streams[0..requested_count], stream_id)) {
                    requested_streams[requested_count] = stream_id;
                    requested_count += 1;
                }
            }
        }

        var reset_streams: [dcep.maximum_channels_limit]u16 = undefined;
        var reset_count: usize = 0;
        for (requested_streams[0..requested_count]) |stream_id| {
            const channel_entry = self.dcep.channel(stream_id) orelse continue;
            if (channel_entry.state == .closing) continue;
            reset_streams[reset_count] = stream_id;
            reset_count += 1;
        }
        self.last_received_reconfig_sequence = request.request_sequence;
        if (reset_count == 0) {
            const response = [_]sctp.ReconfigParameter{.{
                .response = .{
                    .response_sequence = request.request_sequence,
                    .result = .success_nothing_to_do,
                },
            }};
            const datagram = try self.encodeReconfigDatagram(&response);
            datagrams.append(self.allocator, datagram) catch |err| {
                self.allocator.free(datagram);
                return err;
            };
            return;
        }

        try self.pending_closes.ensureUnusedCapacity(self.allocator, reset_count);
        const request_sequence = self.next_reconfig_sequence;
        const parameters = [_]sctp.ReconfigParameter{.{
            .outgoing_ssn_reset = .{
                .request_sequence = request_sequence,
                .response_sequence = request.request_sequence,
                .sender_last_tsn = self.data_endpoint.?.lastAssignedTsn(),
                .streams = reset_streams[0..reset_count],
            },
        }};
        const datagram = try self.encodeReconfigDatagram(&parameters);
        for (reset_streams[0..reset_count]) |stream_id| {
            self.dcep.markClosing(stream_id) catch |err| {
                self.allocator.free(datagram);
                return err;
            };
            self.pending_closes.appendAssumeCapacity(.{
                .stream_id = stream_id,
                .request_sequence = request_sequence,
            });
        }
        self.next_reconfig_sequence +%= 1;
        const datagram_index = datagrams.items.len;
        try datagrams.append(self.allocator, datagram);
        try self.registerPendingReconfiguration(
            request_sequence,
            datagrams.items[datagram_index],
            now_us,
        );
    }

    fn handleReconfigResponse(
        self: *DataChannelSession,
        response: sctp.ReconfigurationResponseView,
        closed_streams: *std.ArrayListUnmanaged(u16),
        outcome: *SessionOutcome,
        now_us: u64,
    ) Error!void {
        if (response.result == .in_progress) {
            for (self.pending_reconfigurations.items) |*pending| {
                if (pending.request_sequence != response.response_sequence) {
                    continue;
                }
                pending.sent_at_us = now_us;
                break;
            }
            return;
        }
        self.removePendingReconfiguration(response.response_sequence);
        const success = response.result == .success_nothing_to_do or
            response.result == .success_performed;
        var index: usize = 0;
        while (index < self.pending_closes.items.len) {
            const pending = self.pending_closes.items[index];
            if (pending.request_sequence != response.response_sequence) {
                index += 1;
                continue;
            }
            _ = self.pending_closes.orderedRemove(index);
            if (success) {
                _ = self.dcep.closeChannel(pending.stream_id);
                try closed_streams.append(self.allocator, pending.stream_id);
            } else {
                self.dcep.reopen(pending.stream_id) catch {};
                outcome.close_failures += 1;
            }
        }
    }

    fn sendReconfigDenied(
        self: *DataChannelSession,
        request_sequence: u32,
        datagrams: *std.ArrayListUnmanaged([]u8),
    ) Error!void {
        const parameters = [_]sctp.ReconfigParameter{.{
            .response = .{
                .response_sequence = request_sequence,
                .result = .denied,
            },
        }};
        const datagram = try self.encodeReconfigDatagram(&parameters);
        datagrams.append(self.allocator, datagram) catch |err| {
            self.allocator.free(datagram);
            return err;
        };
    }

    fn encodeReconfigDatagram(
        self: *DataChannelSession,
        parameters: []const sctp.ReconfigParameter,
    ) Error![]u8 {
        const chunk = try sctp.encodeReconfigChunk(self.allocator, .{
            .parameters = parameters,
        });
        defer self.allocator.free(chunk);
        const chunks = [_][]const u8{chunk};
        return sctp.encodePacket(
            self.allocator,
            self.association.local_port,
            self.association.remote_port,
            self.association.remote_verification_tag,
            &chunks,
        );
    }

    fn registerPendingReconfiguration(
        self: *DataChannelSession,
        request_sequence: u32,
        datagram: []const u8,
        now_us: u64,
    ) Error!void {
        const owned = try self.allocator.dupe(u8, datagram);
        errdefer self.allocator.free(owned);
        try self.pending_reconfigurations.append(
            self.allocator,
            .{
                .request_sequence = request_sequence,
                .datagram = owned,
                .sent_at_us = now_us,
            },
        );
    }

    fn removePendingReconfiguration(
        self: *DataChannelSession,
        request_sequence: u32,
    ) void {
        var index: usize = 0;
        while (index < self.pending_reconfigurations.items.len) {
            if (self.pending_reconfigurations.items[index].request_sequence !=
                request_sequence)
            {
                index += 1;
                continue;
            }
            const removed = self.pending_reconfigurations.orderedRemove(index);
            self.allocator.free(removed.datagram);
        }
    }

    fn reconfigurationDeadline(
        self: *const DataChannelSession,
        pending: *const PendingReconfiguration,
    ) ?u64 {
        if (pending.retransmissions >=
            self.config.data_options.maximum_retransmits)
        {
            return null;
        }
        return std.math.add(
            u64,
            pending.sent_at_us,
            self.config.data_options.retransmission_timeout_us,
        ) catch std.math.maxInt(u64);
    }

    fn freeOwnedDatagrams(
        self: *DataChannelSession,
        datagrams: [][]u8,
    ) void {
        for (datagrams) |bytes| self.allocator.free(bytes);
        if (datagrams.len != 0) self.allocator.free(datagrams);
    }

    fn freeOwnedReceived(
        self: *DataChannelSession,
        messages: []ReceivedMessage,
    ) void {
        for (messages) |*message| message.deinit(self.allocator);
        if (messages.len != 0) self.allocator.free(messages);
    }
};

fn containsStreamId(streams: []const u16, stream_id: u16) bool {
    for (streams) |candidate| {
        if (candidate == stream_id) return true;
    }
    return false;
}

test "DataChannel session completes handshake, DCEP open, messages and SACK" {
    const allocator = std.testing.allocator;
    var client = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
        .assembler_options = .{
            .maximum_message_bytes = 1024,
            .maximum_streams = 4,
            .maximum_fragments_per_message = 8,
        },
    });
    defer client.deinit();
    var server = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .server,
            .local_port = 5001,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
        .assembler_options = .{
            .maximum_message_bytes = 1024,
            .maximum_streams = 4,
            .maximum_fragments_per_message = 8,
        },
    });
    defer server.deinit();

    var server_start = try server.start();
    defer server_start.deinit(allocator);
    try std.testing.expect(!server_start.established);
    var client_init = try client.start();
    defer client_init.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), client_init.datagrams.len);

    var server_ack = try server.handlePacket(client_init.datagrams[0], 10);
    defer server_ack.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), server_ack.datagrams.len);
    var client_echo = try client.handlePacket(server_ack.datagrams[0], 20);
    defer client_echo.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), client_echo.datagrams.len);
    var server_cookie_ack = try server.handlePacket(client_echo.datagrams[0], 30);
    defer server_cookie_ack.deinit(allocator);
    try std.testing.expect(server_cookie_ack.handshake_completed);
    try std.testing.expect(server_cookie_ack.established);
    try std.testing.expectEqual(@as(usize, 1), server_cookie_ack.datagrams.len);
    var client_done = try client.handlePacket(server_cookie_ack.datagrams[0], 40);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.handshake_completed);
    try std.testing.expect(client_done.established);

    var opened = try client.openChannel(.{
        .channel_type = .reliable_unordered,
        .priority = 4,
        .label = "chat",
        .protocol = "text",
    }, 50);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0), opened.stream_id);
    var server_open = try server.handlePacket(opened.data.datagram, 60);
    defer server_open.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), server_open.datagrams.len);
    for (server_open.datagrams) |datagram| {
        var client_outcome = try client.handlePacket(datagram, 70);
        defer client_outcome.deinit(allocator);
    }
    try std.testing.expectEqual(dcep.ChannelState.open, client.channel(0).?.state);

    var sent = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .string,
        .user_data = "hello",
        .maximum_fragment_bytes = 2,
    }, 80);
    defer sent.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), sent.packets.len);
    var completed_message = false;
    for (sent.packets) |packet| {
        var outcome = try server.handlePacket(packet.datagram, 90);
        defer outcome.deinit(allocator);
        if (outcome.received.len != 0) {
            try std.testing.expectEqual(@as(usize, 1), outcome.received.len);
            try std.testing.expectEqualStrings("hello", outcome.received[0].user_data);
            try std.testing.expectEqual(sctp.ppid_webrtc_string, outcome.received[0].ppid);
            completed_message = true;
        }
    }
    try std.testing.expect(completed_message);
    try std.testing.expectEqual(dcep.ChannelState.open, server.channel(0).?.state);
}

test "DataChannel session rolls back OPEN when SCTP queue is full" {
    const allocator = std.testing.allocator;
    var session = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 4,
            .inbound_streams = 4,
        },
        .dtls_role = .client,
        .data_options = .{
            .maximum_sent_chunks = 1,
        },
    });
    defer session.deinit();

    var init_outcome = try session.start();
    defer init_outcome.deinit(allocator);
    const fake_init_ack = try buildTestInitAck(allocator);
    defer allocator.free(fake_init_ack);
    var handshake = try session.handlePacket(fake_init_ack, 1);
    defer handshake.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), handshake.datagrams.len);
    const fake_cookie_ack = try buildTestCookieAck(allocator);
    defer allocator.free(fake_cookie_ack);
    var established = try session.handlePacket(fake_cookie_ack, 2);
    defer established.deinit(allocator);
    try std.testing.expect(established.established);

    var first = try session.openChannel(.{
        .channel_type = .reliable,
        .label = "one",
    }, 3);
    defer first.deinit(allocator);
    try std.testing.expectError(
        error.OutOfCapacity,
        session.openChannel(.{
            .channel_type = .reliable,
            .label = "two",
        }, 4),
    );
    try std.testing.expectEqual(@as(usize, 1), session.channelCount());
}

test "DataChannel session forces ordered sends before ACK and unordered after" {
    const allocator = std.testing.allocator;
    var client = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
    });
    defer client.deinit();
    var server = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .server,
            .local_port = 5001,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
    });
    defer server.deinit();
    try completeTestHandshake(allocator, &client, &server);

    var opened = try client.openChannel(.{
        .channel_type = .reliable_unordered,
        .label = "unordered",
    }, 10);
    defer opened.deinit(allocator);
    var server_open = try server.handlePacket(opened.data.datagram, 20);
    defer server_open.deinit(allocator);

    var before_ack = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .string,
        .user_data = "early",
        .maximum_fragment_bytes = 2,
    }, 30);
    defer before_ack.deinit(allocator);
    for (before_ack.packets) |packet| {
        var iterator = sctp.ChunkIterator.init(packet.datagram);
        const chunk = try sctp.decodeDataChunk((try iterator.next()).?);
        try std.testing.expect((chunk.flags & sctp.data_flag_unordered) == 0);
        try std.testing.expectEqual(@as(u16, 1), chunk.stream_sequence);
    }

    for (server_open.datagrams) |datagram| {
        var outcome = try client.handlePacket(datagram, 40);
        defer outcome.deinit(allocator);
    }
    try std.testing.expectEqual(dcep.ChannelState.open, client.channel(0).?.state);

    var after_ack = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .string,
        .user_data = "late",
        .maximum_fragment_bytes = 2,
    }, 50);
    defer after_ack.deinit(allocator);
    for (after_ack.packets) |packet| {
        var iterator = sctp.ChunkIterator.init(packet.datagram);
        const chunk = try sctp.decodeDataChunk((try iterator.next()).?);
        try std.testing.expect((chunk.flags & sctp.data_flag_unordered) != 0);
        try std.testing.expectEqual(@as(u16, 0), chunk.stream_sequence);
    }
}

test "DataChannel session closes channels with RFC 6525 stream reset handshake" {
    const allocator = std.testing.allocator;
    var client = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
    });
    defer client.deinit();
    var server = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .server,
            .local_port = 5001,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
    });
    defer server.deinit();
    try completeTestHandshake(allocator, &client, &server);
    try openTestChannel(allocator, &client, &server);

    var client_close = try client.closeChannel(0, 5);
    defer client_close.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0), client_close.stream_id);
    try std.testing.expectEqual(@as(u32, 100), client_close.request_sequence);
    try std.testing.expectEqual(@as(?u64, 200_005), client.nextRetransmitDeadlineUs());
    try std.testing.expectEqual(dcep.ChannelState.closing, client.channel(0).?.state);
    try std.testing.expectError(
        error.InvalidState,
        client.sendMessage(.{
            .stream_id = 0,
            .kind = .string,
            .user_data = "closed",
        }, 5),
    );

    var server_close = try server.handlePacket(client_close.datagram, 10);
    defer server_close.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 200_010), server.nextRetransmitDeadlineUs());
    try std.testing.expectEqual(@as(usize, 1), server_close.datagrams.len);
    try std.testing.expectEqual(@as(usize, 0), server_close.closed_streams.len);
    try std.testing.expectEqual(dcep.ChannelState.closing, server.channel(0).?.state);
    var server_close_iterator = sctp.ChunkIterator.init(server_close.datagrams[0]);
    const server_close_decoded = try sctp.decodeReconfigChunk(
        (try server_close_iterator.next()).?,
    );
    try std.testing.expectEqual(@as(usize, 2), server_close_decoded.parameter_count);
    const server_parameters = server_close_decoded.slice();
    try std.testing.expect(server_parameters[0] == .response);
    try std.testing.expectEqual(
        @as(u32, 100),
        server_parameters[0].response.response_sequence,
    );
    try std.testing.expectEqual(
        sctp.ReconfigResult.success_performed,
        server_parameters[0].response.result,
    );
    try std.testing.expect(server_parameters[1] == .outgoing_ssn_reset);
    const server_request = server_parameters[1].outgoing_ssn_reset;
    try std.testing.expectEqual(@as(u32, 200), server_request.request_sequence);
    try std.testing.expectEqual(@as(u32, 100), server_request.response_sequence);
    try std.testing.expectEqual(@as(usize, 1), server_request.streams.count());
    try std.testing.expectEqual(@as(u16, 0), try server_request.streams.at(0));

    var client_response = try client.handlePacket(
        server_close.datagrams[0],
        20,
    );
    defer client_response.deinit(allocator);
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);
    try std.testing.expectEqual(@as(usize, 1), client_response.closed_streams.len);
    try std.testing.expectEqual(@as(u16, 0), client_response.closed_streams[0]);
    try std.testing.expect(client.channel(0) == null);
    try std.testing.expectEqual(@as(usize, 1), client_response.datagrams.len);
    var client_response_iterator = sctp.ChunkIterator.init(client_response.datagrams[0]);
    const client_response_decoded = try sctp.decodeReconfigChunk(
        (try client_response_iterator.next()).?,
    );
    try std.testing.expectEqual(@as(usize, 1), client_response_decoded.parameter_count);
    try std.testing.expect(client_response_decoded.slice()[0] == .response);
    try std.testing.expectEqual(
        @as(u32, 200),
        client_response_decoded.slice()[0].response.response_sequence,
    );
    try std.testing.expectEqual(
        sctp.ReconfigResult.success_nothing_to_do,
        client_response_decoded.slice()[0].response.result,
    );

    var server_done = try server.handlePacket(client_response.datagrams[0], 30);
    defer server_done.deinit(allocator);
    try std.testing.expectEqual(
        @as(usize, 0),
        server.pending_reconfigurations.items.len,
    );
    try std.testing.expectEqual(@as(usize, 1), server_done.closed_streams.len);
    try std.testing.expectEqual(@as(u16, 0), server_done.closed_streams[0]);
    try std.testing.expect(server.channel(0) == null);
    try std.testing.expectEqual(@as(usize, 0), client.pending_closes.items.len);
    try std.testing.expectEqual(@as(usize, 0), server.pending_closes.items.len);
}

test "DataChannel session reopens a channel when stream reset is denied" {
    const allocator = std.testing.allocator;
    var client = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
    });
    defer client.deinit();
    var server = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .server,
            .local_port = 5001,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
    });
    defer server.deinit();
    try completeTestHandshake(allocator, &client, &server);
    try openTestChannel(allocator, &client, &server);

    var client_close = try client.closeChannel(0, 5);
    defer client_close.deinit(allocator);
    const parameters = [_]sctp.ReconfigParameter{.{
        .response = .{
            .response_sequence = client_close.request_sequence,
            .result = .denied,
        },
    }};
    const chunk = try sctp.encodeReconfigChunk(allocator, .{
        .parameters = &parameters,
    });
    defer allocator.free(chunk);
    const chunks = [_][]const u8{chunk};
    const packet = try sctp.encodePacket(
        allocator,
        5001,
        5000,
        0x1111_1111,
        &chunks,
    );
    defer allocator.free(packet);
    var outcome = try client.handlePacket(packet, 20);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), outcome.close_failures);
    try std.testing.expectEqual(dcep.ChannelState.open, client.channel(0).?.state);
    try std.testing.expectEqual(@as(usize, 0), client.pending_closes.items.len);
}

test "DataChannel session retransmits RE-CONFIG timers until response" {
    const allocator = std.testing.allocator;
    var client = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5001,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
        .data_options = .{
            .retransmission_timeout_us = 100_000,
            .maximum_retransmits = 2,
        },
    });
    defer client.deinit();
    var server = try DataChannelSession.init(allocator, .{
        .association = .{
            .role = .server,
            .local_port = 5001,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
    });
    defer server.deinit();
    try completeTestHandshake(allocator, &client, &server);
    try openTestChannel(allocator, &client, &server);

    var close = try client.closeChannel(0, 1_000);
    defer close.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 101_000), client.nextRetransmitDeadlineUs());
    try std.testing.expect((try client.pollRetransmit(100_999)) == null);

    const in_progress = [_]sctp.ReconfigParameter{.{
        .response = .{
            .response_sequence = close.request_sequence,
            .result = .in_progress,
        },
    }};
    const progress_chunk = try sctp.encodeReconfigChunk(allocator, .{
        .parameters = &in_progress,
    });
    defer allocator.free(progress_chunk);
    const progress_chunks = [_][]const u8{progress_chunk};
    const progress_packet = try sctp.encodePacket(
        allocator,
        5001,
        5000,
        0x1111_1111,
        &progress_chunks,
    );
    defer allocator.free(progress_packet);
    var progress = try client.handlePacket(progress_packet, 50_000);
    defer progress.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 150_000), client.nextRetransmitDeadlineUs());

    var first_retry = (try client.pollRetransmit(150_000)).?;
    defer first_retry.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 0), first_retry.tsn);
    var retry_iterator = sctp.ChunkIterator.init(first_retry.datagram);
    const retry_chunk = try sctp.decodeReconfigChunk(
        (try retry_iterator.next()).?,
    );
    const retry_parameters = retry_chunk.slice();
    try std.testing.expect(retry_parameters[0] == .outgoing_ssn_reset);
    try std.testing.expectEqual(
        close.request_sequence,
        retry_parameters[0].outgoing_ssn_reset.request_sequence,
    );
    try std.testing.expectEqual(@as(?u64, 250_000), client.nextRetransmitDeadlineUs());
    try std.testing.expectEqual(
        @as(u64, 1),
        client.stats().reconfig_retransmissions_sent,
    );

    var second_retry = (try client.pollRetransmit(250_000)).?;
    defer second_retry.deinit(allocator);
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);
    try std.testing.expect((try client.pollRetransmit(1_000_000)) == null);
    try std.testing.expectEqual(
        @as(u64, 2),
        client.stats().reconfig_retransmissions_sent,
    );

    const success = [_]sctp.ReconfigParameter{.{
        .response = .{
            .response_sequence = close.request_sequence,
            .result = .success_performed,
        },
    }};
    const success_chunk = try sctp.encodeReconfigChunk(allocator, .{
        .parameters = &success,
    });
    defer allocator.free(success_chunk);
    const success_chunks = [_][]const u8{success_chunk};
    const success_packet = try sctp.encodePacket(
        allocator,
        5001,
        5000,
        0x1111_1111,
        &success_chunks,
    );
    defer allocator.free(success_packet);
    var done = try client.handlePacket(success_packet, 1_000_010);
    defer done.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), done.closed_streams.len);
    try std.testing.expect(client.channel(0) == null);
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);
}

fn buildTestInitAck(allocator: std.mem.Allocator) ![]u8 {
    const cookie: [24]u8 = @splat(1);
    const parameters = [_]sctp.InitParameter{.{
        .param_type = sctp.param_state_cookie,
        .value = &cookie,
    }};
    const chunk = try sctp.encodeInitAckChunk(allocator, .{
        .initiate_tag = 0x2222_2222,
        .advertised_receiver_window_credit = 65_536,
        .outbound_streams = 4,
        .inbound_streams = 4,
        .initial_tsn = 200,
        .parameters = &parameters,
    });
    defer allocator.free(chunk);
    const chunks = [_][]const u8{chunk};
    return sctp.encodePacket(allocator, 5001, 5000, 0x1111_1111, &chunks);
}

fn buildTestCookieAck(allocator: std.mem.Allocator) ![]u8 {
    const chunk = try sctp.encodeCookieAckChunk(allocator);
    defer allocator.free(chunk);
    const chunks = [_][]const u8{chunk};
    return sctp.encodePacket(allocator, 5001, 5000, 0x1111_1111, &chunks);
}

fn completeTestHandshake(
    allocator: std.mem.Allocator,
    client: *DataChannelSession,
    server: *DataChannelSession,
) !void {
    var server_start = try server.start();
    defer server_start.deinit(allocator);
    var client_init = try client.start();
    defer client_init.deinit(allocator);
    var server_ack = try server.handlePacket(client_init.datagrams[0], 1);
    defer server_ack.deinit(allocator);
    var client_echo = try client.handlePacket(server_ack.datagrams[0], 2);
    defer client_echo.deinit(allocator);
    var server_cookie_ack = try server.handlePacket(client_echo.datagrams[0], 3);
    defer server_cookie_ack.deinit(allocator);
    var client_done = try client.handlePacket(server_cookie_ack.datagrams[0], 4);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.established);
    try std.testing.expect(server_cookie_ack.established);
}

fn openTestChannel(
    allocator: std.mem.Allocator,
    client: *DataChannelSession,
    server: *DataChannelSession,
) !void {
    var opened = try client.openChannel(.{
        .channel_type = .reliable,
        .label = "close",
    }, 10);
    defer opened.deinit(allocator);
    var server_open = try server.handlePacket(opened.data.datagram, 20);
    defer server_open.deinit(allocator);
    for (server_open.datagrams) |datagram| {
        var outcome = try client.handlePacket(datagram, 30);
        defer outcome.deinit(allocator);
    }
    try std.testing.expectEqual(dcep.ChannelState.open, client.channel(0).?.state);
    try std.testing.expectEqual(dcep.ChannelState.open, server.channel(0).?.state);
}
