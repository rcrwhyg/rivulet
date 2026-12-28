const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const srt_pkg = @import("rivulet_srt");
const srt = srt_pkg.framing;
const srt_crypto = srt_pkg.crypto;
const flow = srt_pkg.flow;
const tsbpd_mod = srt_pkg.tsbpd;
const congestion_mod = srt_pkg.congestion;
const rtt_mod = srt_pkg.rtt;
const ack_frequency_mod = srt_pkg.ack_frequency;
const codec_conformance = @import("rivulet-protocols").codec_conformance;

/// A sans-I/O SRT media data-path facade. It composes the wire codec, receiver
/// loss tracking, ACK/NAK handling, retransmission queues and TSBPD delivery
/// with the Rivulet producer. UDP, timers, admission and handshake remain
/// adapter responsibilities.
pub const SessionError = srt_crypto.CryptoError || flow.FlowError ||
    tsbpd_mod.TsbpdError || core.Error || std.mem.Allocator.Error || error{
    UnexpectedPacket,
    UnexpectedState,
    TimestampOverflow,
} || congestion_mod.Error || rtt_mod.Error || ack_frequency_mod.Error;

pub const Config = struct {
    local_socket_id: u32,
    peer_socket_id: u32,
    track: media.Track,
    sender_initial_sequence: u32,
    receiver_initial_sequence: u32,
    delivery_delay_us: u32 = 120_000,
    late_tolerance_us: u32 = 0,
    receive_maximum_packets: usize = 1_024,
    receive_maximum_bytes: usize = 1_048_576,
    receive_maximum_frame_packets: usize = 1_024,
    receive_maximum_frame_bytes: usize = 1_048_576,
    send_maximum_packets: usize = 1_024,
    send_maximum_bytes: usize = 1_048_576,
    send_maximum_frame_packets: usize = 1_024,
    send_maximum_frame_bytes: usize = 1_048_576,
    maximum_retransmission_ranges: usize = 64,
    maximum_transmissions: u32 = 4,
    retransmission_timeout_us: u32 = 100_000,
    maximum_packet_age_us: u32 = 1_000_000,
    gap_abandonment_timeout_us: u32 = 200_000,
    keepalive_interval_us: u32 = 10_000_000,
    ack_mode: AckMode = .light,
    ack_every_packets: u32 = 1,
    ack_interval_us: u32 = 0,
    adaptive_ack: bool = false,
    transmit_key: ?srt_crypto.TrafficKey = null,
    receive_key: ?srt_crypto.TrafficKey = null,

    pub fn validate(self: *const Config) SessionError!void {
        if (self.local_socket_id == 0 or self.peer_socket_id == 0) return error.InvalidArgument;
        if (self.track.clock_rate == 0 or !self.track.enabled) return error.InvalidArgument;
        if (self.sender_initial_sequence >= srt.sequence_modulus or
            self.receiver_initial_sequence >= srt.sequence_modulus) return error.InvalidArgument;
        if (self.receive_maximum_frame_packets == 0 or
            self.receive_maximum_frame_packets > 4_096) return error.InvalidArgument;
        if (self.receive_maximum_frame_bytes == 0 or
            self.receive_maximum_frame_bytes > 64 * 1024 * 1024) return error.InvalidArgument;
        if (self.send_maximum_frame_packets == 0 or
            self.send_maximum_frame_packets > 4_096) return error.InvalidArgument;
        if (self.send_maximum_frame_bytes == 0 or
            self.send_maximum_frame_bytes > 64 * 1024 * 1024) return error.InvalidArgument;
        if (self.retransmission_timeout_us == 0 or self.maximum_packet_age_us == 0) {
            return error.InvalidArgument;
        }
        if (self.gap_abandonment_timeout_us > 60_000_000) return error.InvalidArgument;
        if (self.keepalive_interval_us == 0 or self.keepalive_interval_us > 60_000_000) {
            return error.InvalidArgument;
        }
        if (self.ack_every_packets == 0 or self.ack_every_packets > 1_024) {
            return error.InvalidArgument;
        }
        if (self.ack_interval_us > 1_000_000) return error.InvalidArgument;
    }
};

pub const AckMode = enum(u8) {
    light,
    full,
};

pub const OutboundRequest = struct {
    payload: []const u8,
    position: srt.PacketPosition,
    ordered: bool,
    message_number: u32,
    timestamp_microseconds: u32,
    enqueued_at_microseconds: u64,
};

pub const OutboundFrameRequest = struct {
    payload: []const u8,
    message_number: u32,
    timestamp_microseconds: u32,
    enqueued_at_microseconds: u64,
};

pub const OutboundFrame = struct {
    packets: [][]u8,

    pub fn deinit(self: *OutboundFrame, allocator: std.mem.Allocator) void {
        for (self.packets) |wire| allocator.free(wire);
        allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const RetransmissionBatch = struct {
    packets: [][]u8,

    pub fn deinit(self: *RetransmissionBatch, allocator: std.mem.Allocator) void {
        if (self.packets.len == 0) {
            self.* = undefined;
            return;
        }
        for (self.packets) |wire| allocator.free(wire);
        allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const DropRequestResult = struct {
    requested: u64,
    dropped: usize,
};

pub const DataOutcome = struct {
    published_count: usize,
    /// Caller-owned ACK datagram when the configured batching policy says an
    /// acknowledgement is due.
    ack_wire: ?[]u8,
};

pub const DeliveryPoll = struct {
    published_count: usize,
    gap_packets_abandoned: u64,
};

pub const IncomingOutcome = union(enum) {
    data: DataOutcome,
    acknowledged: u32,
    retransmitted: RetransmissionBatch,
    keepalive,
    shutdown,
    ack_acked: u32,
    peer_error: u32,
    congestion_warning,
    drop_request: DropRequestResult,
    ignored,
};

pub const Stats = struct {
    local_socket_id: u32,
    peer_socket_id: u32,
    received_packets: u64,
    duplicate_packets: u64,
    published_packets: u64,
    sender_packets_sent: u64,
    sender_packets_retransmitted: u64,
    sender_packets_acked: u64,
    sender_packets_dropped: u64,
    encrypted_packets_sent: u64,
    encrypted_packets_received: u64,
    decryption_rejected: u64,
    sender_outstanding_packets: u64,
    sender_outstanding_bytes: u64,
    delivery_queued_packets: u64,
    delivery_queued_bytes: u64,
    delivery_late_dropped_packets: u64,
    delivery_gap_abandoned_packets: u64,
    delivery_orphan_packets: u64,
    delivery_assembly_discards: u64,
    delivery_delivered_packets: u64,
    delivery_pending_loss_packets: u64,
    congestion_window_packets: u32,
    pacing_rate_bytes_per_second: u64,
    acks_applied: u64,
    loss_events: u64,
    timeouts: u64,
    srtt_us: ?u32,
    rttvar_us: u32,
    rto_us: u32,
    ack_ack_samples: u64,
    ack_every_packets: u32,
    ack_interval_us: u32,
    shutdown_received: bool,
    shutdown_sent: bool,
};

const PendingAck = struct {
    ack_number: u32,
    sent_at_us: u64,
};

const pending_ack_slots = 32;

pub const SrtMediaSession = struct {
    allocator: std.mem.Allocator,
    config: Config,
    producer: *media.Pipeline,
    tracks: []media.Track,
    sender: flow.SendQueue,
    receiver: flow.LossTracker,
    delivery: tsbpd_mod.Tsbpd,
    congestion_controller: congestion_mod.Controller,
    rtt_estimator: rtt_mod.Estimator,
    assembling: ?Assembly = null,
    next_frame_sequence: u64 = 1,
    received_packets: u64 = 0,
    duplicate_packets: u64 = 0,
    published_packets: u64 = 0,
    last_activity_us: u64 = 0,
    shutdown_received: bool = false,
    shutdown_sent: bool = false,
    peer_error_received: ?u32 = null,
    delivery_orphan_packets: u64 = 0,
    delivery_assembly_discards: u64 = 0,
    next_ack_number: u32 = 1,
    pending_acks: [pending_ack_slots]?PendingAck = @splat(null),
    ack_ack_samples: u64 = 0,
    ack_packets_since_send: u32 = 0,
    last_ack_sent_us: ?u64 = null,
    ack_frequency_controller: ?ack_frequency_mod.Controller = null,
    transmit_key: ?srt_crypto.TrafficKey = null,
    receive_key: ?srt_crypto.TrafficKey = null,
    encrypted_packets_sent: u64 = 0,
    encrypted_packets_received: u64 = 0,
    decryption_rejected: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        config_arg: Config,
    ) SessionError!SrtMediaSession {
        var config = config_arg;
        try config.validate();
        var transmit_key = config.transmit_key;
        var receive_key = config.receive_key;
        errdefer if (transmit_key) |*key| key.deinit();
        errdefer if (receive_key) |*key| key.deinit();
        config.transmit_key = null;
        config.receive_key = null;
        const tracks = try allocator.dupe(media.Track, &.{config.track});
        errdefer allocator.free(tracks);
        var sender = flow.SendQueue.init(
            allocator,
            config.sender_initial_sequence,
            config.send_maximum_packets,
            config.send_maximum_bytes,
            config.maximum_transmissions,
        ) catch |err| return mapFlow(err);
        errdefer sender.deinit();
        var receiver = flow.LossTracker.init(
            allocator,
            config.receiver_initial_sequence,
            config.local_socket_id,
            config.maximum_retransmission_ranges,
        ) catch |err| return mapFlow(err);
        errdefer receiver.deinit();
        var delivery = tsbpd_mod.Tsbpd.init(allocator, .{
            .delivery_delay_us = config.delivery_delay_us,
            .late_tolerance_us = config.late_tolerance_us,
            .destination_socket_id = config.local_socket_id,
            .initial_sequence = config.receiver_initial_sequence,
            .maximum_packets = config.receive_maximum_packets,
            .maximum_bytes = config.receive_maximum_bytes,
        }) catch |err| return mapTsbpd(err);
        errdefer delivery.deinit();
        const congestion_controller = try congestion_mod.Controller.init(.{}, 0);
        const rtt_estimator = try rtt_mod.Estimator.init(.{});
        const ack_frequency_controller = if (config.adaptive_ack)
            try ack_frequency_mod.Controller.init(.{})
        else
            null;
        return .{
            .allocator = allocator,
            .config = config,
            .producer = producer,
            .tracks = tracks,
            .sender = sender,
            .receiver = receiver,
            .delivery = delivery,
            .congestion_controller = congestion_controller,
            .rtt_estimator = rtt_estimator,
            .ack_frequency_controller = ack_frequency_controller,
            .transmit_key = transmit_key,
            .receive_key = receive_key,
        };
    }

    pub fn deinit(self: *SrtMediaSession) void {
        if (self.transmit_key) |*key| key.deinit();
        if (self.receive_key) |*key| key.deinit();
        if (self.assembling) |*assembly| assembly.deinit(self.allocator);
        self.delivery.deinit();
        self.receiver.deinit();
        self.sender.deinit();
        self.allocator.free(self.tracks);
        self.* = undefined;
    }

    /// Anchors control-plane activity timers at session establishment time so
    /// the first keepalive is not emitted because the monotonic clock predates
    /// the session.
    pub fn noteActivity(self: *SrtMediaSession, now_us: u64) void {
        self.last_activity_us = now_us;
    }

    /// Enqueues one bounded SRT payload and returns an independently owned
    /// datagram for the transport adapter to send. The SendQueue retains its own
    /// copy for ACK and retransmission policy.
    pub fn enqueueOutbound(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        request: OutboundRequest,
    ) SessionError![]u8 {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        var encrypted_buffer: [srt.max_payload]u8 = undefined;
        var payload = request.payload;
        var encryption: srt.Encryption = .none;
        if (self.transmit_key) |*key| {
            try srt_crypto.encryptPayload(
                key,
                self.sender.nextSequence(),
                request.payload,
                encrypted_buffer[0..request.payload.len],
            );
            payload = encrypted_buffer[0..request.payload.len];
            encryption = switch (key.selector) {
                .even => .even,
                .odd => .odd,
                .none => return error.InvalidState,
            };
        }
        const packet = self.sender.enqueue(.{
            .payload = payload,
            .position = request.position,
            .ordered = request.ordered,
            .encryption = encryption,
            .message_number = request.message_number,
            .timestamp_microseconds = request.timestamp_microseconds,
            .destination_socket_id = self.config.peer_socket_id,
            .enqueued_at_microseconds = request.enqueued_at_microseconds,
        }) catch |err| return mapFlow(err);
        if (encryption != .none) self.encrypted_packets_sent += 1;
        return srt.encodeData(allocator, packet) catch |err| return mapSrt(err);
    }

    /// Packetizes one message into bounded SRT data packets. On any failure,
    /// all packets already enqueued for the message are rolled back so the
    /// adapter never observes a partial media message.
    pub fn enqueueFrame(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        request: OutboundFrameRequest,
    ) SessionError!OutboundFrame {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (request.payload.len == 0 or request.payload.len > self.config.send_maximum_frame_bytes or
            request.message_number > srt.message_mask) return error.InvalidFrame;
        const packet_count = std.math.divCeil(usize, request.payload.len, srt.max_payload) catch
            return error.PacketTooLarge;
        if (packet_count == 0 or packet_count > self.config.send_maximum_frame_packets) {
            return error.PacketTooLarge;
        }
        var packets: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer {
            for (packets.items) |wire| allocator.free(wire);
            packets.deinit(allocator);
            self.rollbackMessage(request.message_number);
        }
        packets.ensureTotalCapacity(allocator, packet_count) catch |err| return err;
        var offset: usize = 0;
        for (0..packet_count) |index| {
            const remaining = request.payload.len - offset;
            const length = @min(remaining, srt.max_payload);
            const position: srt.PacketPosition = if (packet_count == 1)
                .single
            else if (index == 0)
                .first
            else if (index + 1 == packet_count)
                .last
            else
                .middle;
            const wire = try self.enqueueOutbound(allocator, .{
                .payload = request.payload[offset..][0..length],
                .position = position,
                .ordered = true,
                .message_number = request.message_number,
                .timestamp_microseconds = request.timestamp_microseconds,
                .enqueued_at_microseconds = request.enqueued_at_microseconds,
            });
            packets.appendAssumeCapacity(wire);
            offset += length;
        }
        return .{ .packets = packets.toOwnedSlice(allocator) catch |err| return err };
    }

    /// Removes every queued packet for a message. Message-not-found is treated
    /// as success because rollback may run before the first packet is enqueued.
    pub fn discardMessage(self: *SrtMediaSession, message_number: u32) SessionError!void {
        _ = self.sender.dropMessage(message_number) catch |err| switch (err) {
            error.MessageNotFound => 0,
            else => return mapFlow(err),
        };
    }

    /// Selects timed-out sender packets and returns independent datagrams for
    /// the transport adapter. Timers remain adapter-owned; this method performs
    /// only the state query and retransmission bookkeeping.
    pub fn pollRetransmissions(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) SessionError!RetransmissionBatch {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        const selected = self.sender.collectRetransmissions(
            allocator,
            now_us,
            self.config.retransmission_timeout_us,
        ) catch |err| return mapFlow(err);
        defer allocator.free(selected);
        if (selected.len == 0) return .{ .packets = &.{} };
        const packets = allocator.alloc([]u8, selected.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        var copied: usize = 0;
        errdefer {
            for (packets[0..copied]) |wire| allocator.free(wire);
            allocator.free(packets);
        }
        for (selected) |retransmission| {
            packets[copied] = allocator.dupe(u8, retransmission.wire) catch |err| {
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                };
            };
            copied += 1;
        }
        return .{ .packets = packets };
    }

    pub fn pollRetransmissionsPaced(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        maximum_bytes: usize,
    ) SessionError!RetransmissionBatch {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (maximum_bytes == 0) return .{ .packets = &.{} };
        const token_budget: usize = @intCast(@min(
            self.congestion_controller.availableTokens(now_us),
            maximum_bytes,
        ));
        if (token_budget == 0) return .{ .packets = &.{} };
        const selected = self.sender.collectRetransmissionsBudgeted(
            allocator,
            now_us,
            self.config.retransmission_timeout_us,
            token_budget,
        ) catch |err| return mapFlow(err);
        defer allocator.free(selected);
        if (selected.len == 0) return .{ .packets = &.{} };
        const packets = allocator.alloc([]u8, selected.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        var copied: usize = 0;
        var selected_bytes: usize = 0;
        errdefer {
            for (packets[0..copied]) |wire| allocator.free(wire);
            allocator.free(packets);
        }
        for (selected) |retransmission| {
            packets[copied] = allocator.dupe(u8, retransmission.wire) catch |err| {
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                };
            };
            selected_bytes += retransmission.wire.len;
            copied += 1;
        }
        self.congestion_controller.consume(selected_bytes) catch |err| return err;
        return .{ .packets = packets };
    }

    /// Pops packets whose TSBPD delivery deadline has passed. Timer adapters
    /// call this independently from datagram reception.
    pub fn pollDelivery(self: *SrtMediaSession, now_us: u64) SessionError!usize {
        return self.popDue(now_us);
    }

    pub fn pollDeliveryDetailed(
        self: *SrtMediaSession,
        now_us: u64,
    ) SessionError!DeliveryPoll {
        var abandoned = try self.delivery.abandonHeadGap(
            now_us,
            self.config.gap_abandonment_timeout_us,
        );
        if (abandoned != 0 and self.assembling != null) {
            self.discardAssembly();
            self.delivery_assembly_discards += 1;
        }
        var published_count = try self.popDue(now_us);

        const post_delivery_abandoned = try self.delivery.abandonHeadGap(
            now_us,
            self.config.gap_abandonment_timeout_us,
        );
        abandoned += post_delivery_abandoned;
        if (post_delivery_abandoned != 0 and self.assembling != null) {
            self.discardAssembly();
            self.delivery_assembly_discards += 1;
        }
        published_count += try self.popDue(now_us);

        return .{
            .published_count = published_count,
            .gap_packets_abandoned = abandoned,
        };
    }

    fn rollbackMessage(self: *SrtMediaSession, message_number: u32) void {
        self.discardMessage(message_number) catch |err| switch (err) {
            else => std.debug.assert(false),
        };
    }

    /// Handles one datagram and performs only protocol-state work. The adapter
    /// owns any returned ACK bytes and sends them after the call returns.
    pub fn handleDatagram(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (self.shutdown_received or self.peer_error_received != null) {
            return .ignored;
        }
        const parsed = srt.parseExact(input) catch |err| return mapSrt(err);
        switch (parsed) {
            .control => |control| switch (control.control_type) {
                .ack => return self.handleAck(input, now_us),
                .ack_ack => return self.handleAckAck(input, control, now_us),
                .nak => return self.handleNak(allocator, input, now_us),
                .keepalive => return self.handleKeepalive(control, now_us),
                .shutdown => return self.handleShutdown(control, now_us),
                .congestion_warning => return self.handleCongestionWarning(control, now_us),
                .peer_error => return self.handlePeerError(control, now_us),
                .drop_request => return self.handleDropRequest(allocator, control, now_us),
                else => return .ignored,
            },
            .data => |*packet| return self.handleData(allocator, packet, now_us),
        }
    }

    fn handleData(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        original: *const srt.DataPacket,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        var plaintext: [srt.max_payload]u8 = undefined;
        var decrypted_packet = original.*;
        if (self.receive_key) |*key| {
            const expected_encryption: srt.Encryption = switch (key.selector) {
                .even => .even,
                .odd => .odd,
                .none => return error.InvalidState,
            };
            if (original.encryption != expected_encryption) {
                self.decryption_rejected += 1;
                return .ignored;
            }
            srt_crypto.decryptPayload(
                key,
                original.sequence,
                original.payload,
                plaintext[0..original.payload.len],
            ) catch |err| switch (err) {
                error.InvalidCounter => {
                    self.decryption_rejected += 1;
                    return .ignored;
                },
                else => return err,
            };
            decrypted_packet.payload = plaintext[0..original.payload.len];
            self.encrypted_packets_received += 1;
        } else if (original.encryption != .none) {
            self.decryption_rejected += 1;
            return .ignored;
        }
        const packet = &decrypted_packet;
        if (packet.destination_socket_id != self.config.local_socket_id) return error.UnexpectedPacket;
        self.last_activity_us = now_us;
        const observation = self.receiver.observe(packet) catch |err| return mapFlow(err);
        if (observation == .duplicate) {
            self.duplicate_packets += 1;
            return .ignored;
        }
        _ = self.delivery.push(packet, now_us) catch |err| return mapTsbpd(err);
        self.received_packets += 1;
        self.ack_packets_since_send += 1;
        const ack_interval_us = self.effectiveAckIntervalUs();
        const ack_every_packets = self.effectiveAckEveryPackets();
        const interval_due = if (self.last_ack_sent_us) |last|
            ack_interval_us != 0 and
                now_us -| last >= ack_interval_us
        else
            false;
        const ack_due = self.last_ack_sent_us == null or
            self.ack_packets_since_send >= ack_every_packets or
            interval_due;
        var ack_wire: ?[]u8 = null;
        if (ack_due) {
            ack_wire = try self.encodeAck(allocator, now_us);
            self.ack_packets_since_send = 0;
            self.last_ack_sent_us = now_us;
        }
        const published_count = try self.popDue(now_us);
        return .{ .data = .{
            .published_count = published_count,
            .ack_wire = ack_wire,
        } };
    }

    fn encodeAck(self: *SrtMediaSession, allocator: std.mem.Allocator, now_us: u64) SessionError![]u8 {
        const last_acknowledged = previousSequence(self.receiver.expectedSequence());
        const ack_number = if (self.config.ack_mode == .full) self.next_ack_number else 0;
        const ack_kind: flow.AckKind = switch (self.config.ack_mode) {
            .light => .light,
            .full => .full,
        };
        const ack_wire = flow.encodeAck(allocator, .{
            .kind = ack_kind,
            .ack_number = ack_number,
            .timestamp_microseconds = @truncate(now_us),
            .destination_socket_id = self.config.peer_socket_id,
            .cif = .{
                .last_acknowledged_sequence = last_acknowledged,
                .rtt_microseconds = self.rtt_estimator.srtt() orelse 0,
                .rtt_variance_microseconds = self.rtt_estimator.rttvar_us,
                .available_buffer_packets = 0,
            },
        }) catch |err| return mapFlow(err);
        if (ack_number != 0) self.registerPendingAck(ack_number, now_us);
        return ack_wire;
    }

    /// Emits a delayed ACK when unacknowledged packets remain and the configured
    /// interval has elapsed. Adapters call this from their timer loop.
    pub fn pollAck(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) SessionError!?[]u8 {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        const ack_interval_us = self.effectiveAckIntervalUs();
        if (ack_interval_us == 0 or self.ack_packets_since_send == 0) return null;
        const last = self.last_ack_sent_us orelse return null;
        if (now_us -| last < ack_interval_us) return null;
        const ack_wire = try self.encodeAck(allocator, now_us);
        self.ack_packets_since_send = 0;
        self.last_ack_sent_us = now_us;
        return ack_wire;
    }

    fn effectiveAckEveryPackets(self: *const SrtMediaSession) u32 {
        if (self.ack_frequency_controller) |controller| return controller.every_packets;
        return self.config.ack_every_packets;
    }

    fn effectiveAckIntervalUs(self: *const SrtMediaSession) u32 {
        if (self.ack_frequency_controller) |controller| return controller.interval_us;
        return self.config.ack_interval_us;
    }

    fn handleAck(self: *SrtMediaSession, input: []const u8, now_us: u64) SessionError!IncomingOutcome {
        const ack = flow.parseAck(input) catch |err| return mapFlow(err);
        if (ack.destination_socket_id != self.config.local_socket_id) return error.UnexpectedPacket;
        self.last_activity_us = now_us;
        const first_unacked_sequence = @as(u32, @intCast((@as(u64, ack.cif.last_acknowledged_sequence) + 1) %
            srt.sequence_modulus));
        const latest_send = self.sender.latestSendTimeBefore(first_unacked_sequence);
        self.sender.acknowledgeThrough(first_unacked_sequence) catch |err| return mapFlow(err);
        const measured_rtt: u32 = if (ack.cif.rtt_microseconds != 0)
            ack.cif.rtt_microseconds
        else if (latest_send) |sent_at|
            @intCast(@min(now_us -| sent_at, std.math.maxInt(u32)))
        else
            0;
        if (measured_rtt != 0) {
            self.rtt_estimator.onSample(measured_rtt) catch |err| return err;
            if (self.ack_frequency_controller) |*controller| {
                controller.onRttSample(measured_rtt);
            }
        }
        self.congestion_controller.onAck(measured_rtt);
        return .{ .acknowledged = @intCast(ack.kind.payloadLength()) };
    }

    fn handleAckAck(
        self: *SrtMediaSession,
        input: []const u8,
        control: srt.ControlPacket,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return error.UnexpectedPacket;
        const ack_number = flow.parseAckAck(input) catch |err| return mapFlow(err);
        for (&self.pending_acks) |*entry| {
            const pending = entry.* orelse continue;
            if (pending.ack_number != ack_number) continue;
            const rtt = @min(now_us -| pending.sent_at_us, std.math.maxInt(u32));
            if (rtt != 0) {
                self.rtt_estimator.onSample(@intCast(rtt)) catch |err| return err;
                if (self.ack_frequency_controller) |*controller| {
                    controller.onRttSample(@intCast(rtt));
                }
            }
            entry.* = null;
            self.ack_ack_samples += 1;
            return .{ .ack_acked = ack_number };
        }
        return .ignored;
    }

    fn handleNak(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        const parsed = srt.parseExact(input) catch |err| return mapSrt(err);
        const control = parsed.control;
        if (control.destination_socket_id != self.config.local_socket_id) return error.UnexpectedPacket;
        self.last_activity_us = now_us;
        const ranges = flow.parseNakRanges(allocator, control.payload) catch |err| return mapFlow(err);
        defer allocator.free(ranges);
        var lost_packets: u64 = 0;
        for (ranges) |range| lost_packets += range.packetCount();
        self.congestion_controller.onNak(@intCast(@min(lost_packets, std.math.maxInt(u32))));
        if (self.ack_frequency_controller) |*controller| controller.onLoss();
        const retransmissions = self.sender.collectRetransmissionsForRanges(
            allocator,
            now_us,
            ranges,
        ) catch |err| return mapFlow(err);
        defer allocator.free(retransmissions);
        return .{ .retransmitted = try self.copyRetransmissions(
            allocator,
            retransmissions,
        ) };
    }

    fn handleKeepalive(self: *SrtMediaSession, control: srt.ControlPacket, now_us: u64) IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return .ignored;
        if (control.subtype != 0 or control.type_specific_info != 0 or control.payload.len != 0) {
            return .ignored;
        }
        self.last_activity_us = now_us;
        return .keepalive;
    }

    fn handleShutdown(self: *SrtMediaSession, control: srt.ControlPacket, now_us: u64) IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return .ignored;
        self.last_activity_us = now_us;
        self.shutdown_received = true;
        return .shutdown;
    }

    fn handleCongestionWarning(
        self: *SrtMediaSession,
        control: srt.ControlPacket,
        now_us: u64,
    ) IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return .ignored;
        self.last_activity_us = now_us;
        self.congestion_controller.onNak(1);
        return .congestion_warning;
    }

    fn handlePeerError(
        self: *SrtMediaSession,
        control: srt.ControlPacket,
        now_us: u64,
    ) IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return .ignored;
        self.last_activity_us = now_us;
        self.peer_error_received = control.type_specific_info;
        return .{ .peer_error = control.type_specific_info };
    }

    fn handleDropRequest(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        control: srt.ControlPacket,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        if (control.destination_socket_id != self.config.local_socket_id) return .ignored;
        self.last_activity_us = now_us;
        const ranges = flow.parseNakRanges(allocator, control.payload) catch |err| return mapFlow(err);
        defer allocator.free(ranges);
        var count: u64 = 0;
        for (ranges) |range| count += range.packetCount();
        const dropped = self.sender.dropRanges(ranges) catch |err| return mapFlow(err);
        return .{ .drop_request = .{ .requested = count, .dropped = dropped } };
    }

    fn registerPendingAck(self: *SrtMediaSession, ack_number: u32, now_us: u64) void {
        const slot: usize = @intCast(ack_number % pending_ack_slots);
        self.pending_acks[slot] = .{ .ack_number = ack_number, .sent_at_us = now_us };
        self.next_ack_number +%= 1;
        if (self.next_ack_number == 0) self.next_ack_number = 1;
    }

    fn copyRetransmissions(
        self: *const SrtMediaSession,
        allocator: std.mem.Allocator,
        selected: []const flow.QueuedRetransmission,
    ) SessionError!RetransmissionBatch {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (selected.len == 0) return .{ .packets = &.{} };
        const packets = allocator.alloc([]u8, selected.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        var copied: usize = 0;
        errdefer {
            for (packets[0..copied]) |wire| allocator.free(wire);
            allocator.free(packets);
        }
        for (selected) |retransmission| {
            packets[copied] = allocator.dupe(
                u8,
                retransmission.wire,
            ) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
            copied += 1;
        }
        return .{ .packets = packets };
    }

    /// Emits a keepalive control datagram when the configured idle interval has
    /// elapsed. The adapter owns periodic timer scheduling and sends the result.
    pub fn pollKeepalive(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) SessionError!?[]u8 {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (self.shutdown_received or self.peer_error_received != null) return null;
        if (now_us -| self.last_activity_us < self.config.keepalive_interval_us) return null;
        const wire = srt.encodeControl(allocator, .{
            .control_type = .keepalive,
            .subtype = 0,
            .type_specific_info = 0,
            .timestamp_microseconds = @truncate(now_us),
            .destination_socket_id = self.config.peer_socket_id,
            .payload = &.{},
        }) catch |err| return mapSrt(err);
        self.last_activity_us = now_us;
        return wire;
    }

    pub fn shutdownReceived(self: *const SrtMediaSession) bool {
        return self.shutdown_received;
    }

    pub fn peerErrorReceived(self: *const SrtMediaSession) ?u32 {
        return self.peer_error_received;
    }

    /// Returns the earliest absolute microsecond deadline for delivery,
    /// gap abandonment, keepalive or delayed ACK timer work. Retransmission
    /// pacing remains adapter-budgeted and is intentionally not included so a
    /// congestion-token stall cannot force a zero-timeout polling loop.
    pub fn nextTimerDeadlineUs(self: *const SrtMediaSession) ?u64 {
        var earliest = self.delivery.nextDeadlineAt(
            self.config.gap_abandonment_timeout_us,
        );
        if (self.shutdown_received or self.peer_error_received != null) {
            return earliest;
        }
        const keepalive_deadline = self.last_activity_us +|
            self.config.keepalive_interval_us;
        if (earliest == null or keepalive_deadline < earliest.?) {
            earliest = keepalive_deadline;
        }
        const ack_interval = self.effectiveAckIntervalUs();
        if (ack_interval != 0 and self.ack_packets_since_send != 0) {
            if (self.last_ack_sent_us) |last_ack| {
                const ack_deadline = last_ack +| ack_interval;
                if (earliest == null or ack_deadline < earliest.?) {
                    earliest = ack_deadline;
                }
            }
        }
        return earliest;
    }

    /// Returns a stable sans-I/O statistics snapshot. Adapters may map these
    /// counters into their own metrics registry with session-specific labels.
    pub fn stats(self: *const SrtMediaSession) Stats {
        return .{
            .local_socket_id = self.config.local_socket_id,
            .peer_socket_id = self.config.peer_socket_id,
            .received_packets = self.received_packets,
            .duplicate_packets = self.duplicate_packets,
            .published_packets = self.published_packets,
            .sender_packets_sent = self.sender.packets_sent,
            .sender_packets_retransmitted = self.sender.packets_retransmitted,
            .sender_packets_acked = self.sender.packets_acked,
            .sender_packets_dropped = self.sender.packets_dropped,
            .encrypted_packets_sent = self.encrypted_packets_sent,
            .encrypted_packets_received = self.encrypted_packets_received,
            .decryption_rejected = self.decryption_rejected,
            .sender_outstanding_packets = @intCast(self.sender.outstandingPackets()),
            .sender_outstanding_bytes = @intCast(self.sender.outstandingBytes()),
            .delivery_queued_packets = @intCast(self.delivery.queuedPackets()),
            .delivery_queued_bytes = @intCast(self.delivery.queuedBytes()),
            .delivery_late_dropped_packets = self.delivery.packets_late_dropped,
            .delivery_gap_abandoned_packets = self.delivery.gap_packets_abandoned,
            .delivery_orphan_packets = self.delivery_orphan_packets,
            .delivery_assembly_discards = self.delivery_assembly_discards,
            .delivery_delivered_packets = self.delivery.packets_delivered,
            .delivery_pending_loss_packets = self.delivery.pendingLossCount(),
            .congestion_window_packets = self.congestion_controller.window_packets,
            .pacing_rate_bytes_per_second = self.congestion_controller.pacing_rate_bytes_per_second,
            .acks_applied = self.congestion_controller.acks_applied,
            .loss_events = self.congestion_controller.loss_events,
            .timeouts = self.congestion_controller.timeouts,
            .srtt_us = self.rtt_estimator.srtt(),
            .rttvar_us = self.rtt_estimator.rttvar_us,
            .rto_us = self.rtt_estimator.rto_us,
            .ack_ack_samples = self.ack_ack_samples,
            .ack_every_packets = self.effectiveAckEveryPackets(),
            .ack_interval_us = self.effectiveAckIntervalUs(),
            .shutdown_received = self.shutdown_received,
            .shutdown_sent = self.shutdown_sent,
        };
    }

    pub fn renderShutdown(
        self: *SrtMediaSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) SessionError!?[]u8 {
        if (allocator.ptr != self.allocator.ptr) return error.UnexpectedState;
        if (self.shutdown_sent or self.shutdown_received or
            self.peer_error_received != null) return null;
        const wire = srt.encodeControl(allocator, .{
            .control_type = .shutdown,
            .subtype = 0,
            .type_specific_info = 0,
            .timestamp_microseconds = @truncate(now_us),
            .destination_socket_id = self.config.peer_socket_id,
            .payload = &.{},
        }) catch |err| return mapSrt(err);
        self.shutdown_sent = true;
        self.last_activity_us = now_us;
        return wire;
    }

    pub fn noteSendTimeout(self: *SrtMediaSession) void {
        self.congestion_controller.onTimeout();
    }

    pub fn canSend(self: *SrtMediaSession, bytes: usize, now_us: u64) bool {
        return self.congestion_controller.canSend(bytes, now_us);
    }

    pub fn consumeSend(self: *SrtMediaSession, bytes: usize) SessionError!void {
        self.congestion_controller.consume(bytes) catch |err| return err;
    }

    pub fn srtt(self: *const SrtMediaSession) ?u32 {
        return self.rtt_estimator.srtt();
    }

    pub fn retransmissionTimeout(self: *const SrtMediaSession) u32 {
        return self.rtt_estimator.rto_us;
    }

    fn popDue(self: *SrtMediaSession, now_us: u64) SessionError!usize {
        var published_count: usize = 0;
        while (true) {
            var delivered = (self.delivery.popDue(now_us) catch |err| return mapTsbpd(err)) orelse
                break;
            defer delivered.deinit(self.allocator);
            if (try self.consumeDelivered(&delivered, now_us)) {
                published_count += 1;
                self.published_packets += 1;
            }
        }
        return published_count;
    }

    fn consumeDelivered(
        self: *SrtMediaSession,
        delivered: *const tsbpd_mod.Delivered,
        now_us: u64,
    ) SessionError!bool {
        switch (delivered.position) {
            .single => {
                if (self.assembling != null) {
                    self.discardAssembly();
                    return error.ProtocolViolation;
                }
                try self.publishPayload(
                    delivered.wire,
                    delivered.timestamp_unwrapped_microseconds,
                    now_us,
                );
                return true;
            },
            .first => {
                if (self.assembling != null) {
                    self.discardAssembly();
                    return error.ProtocolViolation;
                }
                self.assembling = .{
                    .message_number = delivered.message_number,
                    .timestamp_microseconds = delivered.timestamp_microseconds,
                    .timestamp_unwrapped_microseconds = delivered.timestamp_unwrapped_microseconds,
                };
                self.appendDelivered(delivered) catch |err| {
                    self.discardAssembly();
                    return err;
                };
                return false;
            },
            .middle => {
                if (self.assembling == null) {
                    self.delivery_orphan_packets += 1;
                    return false;
                }
                self.appendDelivered(delivered) catch |err| {
                    self.discardAssembly();
                    return err;
                };
                return false;
            },
            .last => {
                if (self.assembling == null) {
                    self.delivery_orphan_packets += 1;
                    return false;
                }
                self.appendDelivered(delivered) catch |err| {
                    self.discardAssembly();
                    return err;
                };
                const assembly = if (self.assembling) |*value| value else return error.ProtocolViolation;
                const timestamp = assembly.timestamp_unwrapped_microseconds;
                self.publishPayload(
                    assembly.payload.items,
                    timestamp,
                    now_us,
                ) catch |err| {
                    self.discardAssembly();
                    return err;
                };
                self.discardAssembly();
                return true;
            },
        }
    }

    fn appendDelivered(self: *SrtMediaSession, delivered: *const tsbpd_mod.Delivered) SessionError!void {
        const assembly = if (self.assembling) |*value| value else return error.ProtocolViolation;
        if (assembly.message_number != delivered.message_number) return error.ProtocolViolation;
        if (assembly.packets >= self.config.receive_maximum_frame_packets) return error.ProtocolViolation;
        if (delivered.wire.len > self.config.receive_maximum_frame_bytes -| assembly.payload.items.len) {
            return error.ProtocolViolation;
        }
        try assembly.payload.appendSlice(self.allocator, delivered.wire);
        assembly.packets += 1;
    }

    fn publishPayload(
        self: *SrtMediaSession,
        bytes: []const u8,
        timestamp_microseconds: u64,
        arrival_at_microseconds: u64,
    ) SessionError!void {
        const payload = net.Packet.allocate(self.allocator, bytes.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        errdefer payload.release();
        @memcpy(payload.bytes(), bytes);
        var frame: media.Frame = .{
            .track_id = self.config.track.id,
            .sequence = self.next_frame_sequence,
            .presentation = .{
                .ticks = try timestampMicrosecondsToTicks(
                    timestamp_microseconds,
                    self.config.track.clock_rate,
                ),
                .clock_rate = self.config.track.clock_rate,
            },
            .duration_ticks = 0,
            .wallclock_ns = std.math.mul(
                u64,
                arrival_at_microseconds,
                std.time.ns_per_us,
            ) catch return error.TimestampOverflow,
            .flags = .{
                .ends_access_unit = true,
                .keyframe = self.config.track.codec == .h264 and
                    self.config.track.payload_format == .annexb_elementary and
                    codec_conformance.h264AnnexbKeyframe(bytes),
            },
            .payload = payload,
        };
        self.next_frame_sequence += 1;
        self.producer.publish(&frame, self.tracks) catch |err| {
            frame.release();
            return err;
        };
        frame.release();
    }

    fn discardAssembly(self: *SrtMediaSession) void {
        if (self.assembling) |*assembly| assembly.deinit(self.allocator);
        self.assembling = null;
    }
};

const Assembly = struct {
    message_number: u32,
    timestamp_microseconds: u32,
    timestamp_unwrapped_microseconds: u64,
    payload: std.ArrayListUnmanaged(u8) = .empty,
    packets: usize = 0,

    fn deinit(self: *Assembly, allocator: std.mem.Allocator) void {
        self.payload.deinit(allocator);
        self.* = undefined;
    }
};

fn timestampMicrosecondsToTicks(
    timestamp_microseconds: u64,
    clock_rate: u32,
) SessionError!u64 {
    const scaled = @as(u128, timestamp_microseconds) * clock_rate;
    const ticks = scaled / std.time.us_per_s;
    return std.math.cast(u64, ticks) orelse error.TimestampOverflow;
}

fn previousSequence(sequence: u32) u32 {
    return @intCast((@as(u64, sequence) + srt.sequence_modulus - 1) % srt.sequence_modulus);
}

fn mapSrt(err: srt.SrtError) SessionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

fn mapFlow(err: flow.FlowError) SessionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

fn mapTsbpd(err: tsbpd_mod.TsbpdError) SessionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

const CountingConsumer = struct {
    frames: usize = 0,
    bytes: usize = 0,
    last_ticks: u64 = 0,
    last_wallclock_ns: u64 = 0,
    last_keyframe: bool = false,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = consume,
            },
        };
    }

    fn acceptsTrack(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.bytes += frame.bytes().len;
        self.last_ticks = frame.presentation.ticks;
        self.last_wallclock_ns = frame.wallclock_ns;
        self.last_keyframe = frame.flags.keyframe;
    }
};

fn testConfig() Config {
    return .{
        .local_socket_id = 0x5352_5401,
        .peer_socket_id = 0x5352_5402,
        .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        .sender_initial_sequence = 100,
        .receiver_initial_sequence = 100,
        .delivery_delay_us = 100,
    };
}

test "SRT session fans out data, emits Light ACK and ignores duplicates" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const wire = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "media",
    });
    defer allocator.free(wire);
    const outcome = try session.handleDatagram(allocator, wire, 100);
    try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
    defer allocator.free(outcome.data.ack_wire.?);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(200));
    const ack = try flow.parseAck(outcome.data.ack_wire.?);
    try std.testing.expectEqual(flow.AckKind.light, ack.kind);
    try std.testing.expectEqual(@as(u32, 100), ack.cif.last_acknowledged_sequence);
    try std.testing.expectEqual(@as(usize, 1), counting.frames);

    const duplicate = try session.handleDatagram(allocator, wire, 100);
    try std.testing.expect(duplicate == .ignored);
    try std.testing.expectEqual(@as(u64, 1), session.duplicate_packets);
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
}

test "SRT session encrypts payloads and rejects policy mismatches" {
    const allocator = std.testing.allocator;
    const salt: [srt_crypto.salt_length]u8 = .{
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    };
    const key_bytes: [16]u8 = .{
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    };
    var material = try srt_crypto.KeyMaterial.initEven(
        .aes_128,
        salt,
        &key_bytes,
    );
    defer material.deinit();
    var traffic_key = try material.primaryKey();
    defer traffic_key.deinit();

    var sender_producer = media.Pipeline.init(allocator, 4);
    defer sender_producer.deinit();
    var receiver_producer = media.Pipeline.init(allocator, 4);
    defer receiver_producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try receiver_producer.subscribe(&consumer);

    var sender_config = testConfig();
    sender_config.transmit_key = traffic_key;
    var receiver_config = testConfig();
    receiver_config.local_socket_id = sender_config.peer_socket_id;
    receiver_config.peer_socket_id = sender_config.local_socket_id;
    receiver_config.receive_key = traffic_key;
    var sender = try SrtMediaSession.init(
        allocator,
        &sender_producer,
        sender_config,
    );
    defer sender.deinit();
    var receiver = try SrtMediaSession.init(
        allocator,
        &receiver_producer,
        receiver_config,
    );
    defer receiver.deinit();

    const payload = "encrypted SRT media payload";
    const wire = try sender.enqueueOutbound(allocator, .{
        .payload = payload,
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .enqueued_at_microseconds = 100,
    });
    defer allocator.free(wire);
    const parsed = try srt.parseExact(wire);
    try std.testing.expectEqual(srt.Encryption.even, parsed.data.encryption);
    try std.testing.expect(!std.mem.eql(u8, payload, parsed.data.payload));

    const incoming = try receiver.handleDatagram(allocator, wire, 100);
    defer if (incoming == .data) {
        if (incoming.data.ack_wire) |ack| allocator.free(ack);
    };
    try std.testing.expect(incoming == .data);
    try std.testing.expectEqual(@as(usize, 1), try receiver.pollDelivery(200));
    try std.testing.expectEqual(@as(usize, payload.len), counting.bytes);
    try std.testing.expectEqual(
        @as(u64, 1),
        receiver.stats().encrypted_packets_received,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        receiver.stats().decryption_rejected,
    );
    try std.testing.expectEqual(@as(u64, 1), sender.stats().encrypted_packets_sent);

    const plaintext_wire = try srt.encodeData(allocator, .{
        .sequence = 101,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 2,
        .timestamp_microseconds = 1,
        .destination_socket_id = receiver.config.local_socket_id,
        .payload = "must be rejected",
    });
    defer allocator.free(plaintext_wire);
    const rejected = try receiver.handleDatagram(
        allocator,
        plaintext_wire,
        300,
    );
    try std.testing.expect(rejected == .ignored);
    try std.testing.expectEqual(
        @as(u64, 1),
        receiver.stats().decryption_rejected,
    );
}

test "SRT session exposes a stable data-path statistics snapshot" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const initial = session.stats();
    try std.testing.expectEqual(@as(u64, 0), initial.sender_outstanding_packets);
    try std.testing.expectEqual(@as(?u32, null), initial.srtt_us);
    try std.testing.expectEqual(@as(u32, 1), initial.ack_every_packets);
    try std.testing.expect(!initial.shutdown_sent);
    try std.testing.expect(!initial.shutdown_received);

    for ([_][]const u8{ "one", "two" }, 0..) |payload, index| {
        const wire = try session.enqueueOutbound(allocator, .{
            .payload = payload,
            .position = .single,
            .ordered = true,
            .message_number = @intCast(index + 1),
            .timestamp_microseconds = @intCast(index),
            .enqueued_at_microseconds = 100,
        });
        allocator.free(wire);
    }
    const nak = try flow.encodeNakPacket(allocator, 3, session.config.local_socket_id, &.{
        .{ .first = 100, .last = 101 },
    });
    defer allocator.free(nak);
    var retransmission = try session.handleDatagram(allocator, nak, 300);
    defer retransmission.retransmitted.deinit(allocator);
    try std.testing.expectEqual(
        @as(usize, 2),
        retransmission.retransmitted.packets.len,
    );

    const inbound = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "frame",
    });
    defer allocator.free(inbound);
    const outcome = try session.handleDatagram(allocator, inbound, 100);
    try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
    defer allocator.free(outcome.data.ack_wire.?);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(200));

    const active = session.stats();
    try std.testing.expectEqual(session.config.local_socket_id, active.local_socket_id);
    try std.testing.expectEqual(session.config.peer_socket_id, active.peer_socket_id);
    try std.testing.expectEqual(@as(u64, 1), active.received_packets);
    try std.testing.expectEqual(@as(u64, 0), active.duplicate_packets);
    try std.testing.expectEqual(@as(u64, 1), active.published_packets);
    try std.testing.expectEqual(@as(u64, 2), active.sender_packets_sent);
    try std.testing.expectEqual(@as(u64, 2), active.sender_packets_retransmitted);
    try std.testing.expectEqual(@as(u64, 2), active.sender_outstanding_packets);
    try std.testing.expectEqual(@as(u64, 1), active.delivery_delivered_packets);
    try std.testing.expectEqual(@as(u64, 0), active.delivery_queued_packets);
    try std.testing.expectEqual(@as(u64, 1), active.loss_events);
    try std.testing.expectEqual(@as(?u32, null), active.srtt_us);

    const shutdown = (try session.renderShutdown(allocator, 400)).?;
    defer allocator.free(shutdown);
    try std.testing.expect(session.stats().shutdown_sent);
}

test "SRT session acknowledges sender queues and retransmits after NAK" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const first = try session.enqueueOutbound(allocator, .{
        .payload = "one",
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 100,
    });
    defer allocator.free(first);
    const second = try session.enqueueOutbound(allocator, .{
        .payload = "two",
        .position = .single,
        .ordered = true,
        .message_number = 2,
        .timestamp_microseconds = 2,
        .enqueued_at_microseconds = 100,
    });
    defer allocator.free(second);
    try std.testing.expectEqual(@as(usize, 2), session.sender.outstandingPackets());

    const nak = try flow.encodeNakPacket(allocator, 3, session.config.local_socket_id, &.{
        .{ .first = 100, .last = 101 },
    });
    defer allocator.free(nak);
    var outcome = try session.handleDatagram(allocator, nak, 300);
    defer outcome.retransmitted.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), outcome.retransmitted.packets.len);

    const ack = try flow.encodeAck(allocator, .{
        .kind = .light,
        .ack_number = 0,
        .timestamp_microseconds = 4,
        .destination_socket_id = session.config.local_socket_id,
        .cif = .{ .last_acknowledged_sequence = 101 },
    });
    defer allocator.free(ack);
    const acknowledged = try session.handleDatagram(allocator, ack, 400);
    try std.testing.expectEqual(@as(usize, flow.light_ack_payload), acknowledged.acknowledged);
    try std.testing.expectEqual(@as(usize, 0), session.sender.outstandingPackets());
}

test "SRT session reassembles split messages and preserves timestamp" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const payloads = [_][]const u8{ "first-", "middle-", "last" };
    const positions = [_]srt.PacketPosition{ .first, .middle, .last };
    for (payloads, positions, 0..) |payload, position, index| {
        const wire = try srt.encodeData(allocator, .{
            .sequence = 100 + @as(u32, @intCast(index)),
            .position = position,
            .ordered = true,
            .retransmitted = false,
            .encryption = .none,
            .message_number = 7,
            .timestamp_microseconds = 9_000,
            .destination_socket_id = session.config.local_socket_id,
            .payload = payload,
        });
        defer allocator.free(wire);
        const outcome = try session.handleDatagram(allocator, wire, 9_100);
        try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
        allocator.free(outcome.data.ack_wire.?);
    }
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(9_200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqual(@as(usize, 17), counting.bytes);
    try std.testing.expectEqual(@as(u64, 810), counting.last_ticks);
    try std.testing.expectEqual(@as(u64, 9_200_000), counting.last_wallclock_ns);
    try std.testing.expectEqual(@as(u64, 1), session.published_packets);
}

test "SRT session converts microsecond timestamps to track ticks" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const wire = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1_000_000,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "one-second",
    });
    defer allocator.free(wire);
    const outcome = try session.handleDatagram(allocator, wire, 1_000_100);
    try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
    defer allocator.free(outcome.data.ack_wire.?);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(1_000_200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqual(@as(u64, 90_000), counting.last_ticks);
    try std.testing.expectEqual(@as(u64, 1_000_200_000), counting.last_wallclock_ns);
}

test "SRT session classifies Annex B H264 IDR frames as keyframes" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();

    const keyframe_payload = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42,
        0x00, 0x00, 0x01, 0x65, 0x88,
    };
    const wire = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1_000,
        .destination_socket_id = session.config.local_socket_id,
        .payload = &keyframe_payload,
    });
    defer allocator.free(wire);
    const outcome = try session.handleDatagram(allocator, wire, 1_100);
    defer if (outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(1_200));
    try std.testing.expect(counting.last_keyframe);
}

test "SRT session abandons gaps and discards orphan continuations" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var config = testConfig();
    config.gap_abandonment_timeout_us = 100;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();

    const continuations = [_]struct { sequence: u32, position: srt.PacketPosition }{
        .{ .sequence = 101, .position = .middle },
        .{ .sequence = 102, .position = .last },
    };
    for (continuations) |continuation| {
        const wire = try srt.encodeData(allocator, .{
            .sequence = continuation.sequence,
            .position = continuation.position,
            .ordered = true,
            .retransmitted = false,
            .encryption = .none,
            .message_number = 1,
            .timestamp_microseconds = 1_000,
            .destination_socket_id = session.config.local_socket_id,
            .payload = "orphan",
        });
        defer allocator.free(wire);
        const outcome = try session.handleDatagram(allocator, wire, 1_000);
        if (outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);
    }

    const abandoned = try session.pollDeliveryDetailed(1_200);
    try std.testing.expectEqual(@as(u64, 1), abandoned.gap_packets_abandoned);
    try std.testing.expectEqual(@as(usize, 0), abandoned.published_count);
    try std.testing.expectEqual(@as(u64, 2), session.stats().delivery_orphan_packets);
    try std.testing.expectEqual(
        @as(u64, 0),
        session.stats().delivery_pending_loss_packets,
    );

    const tail = try srt.encodeData(allocator, .{
        .sequence = 102,
        .position = .last,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1_000,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "orphan-tail",
    });
    defer allocator.free(tail);
    const tail_outcome = try session.handleDatagram(allocator, tail, 1_200);
    if (tail_outcome == .data) {
        if (tail_outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);
    }
    try std.testing.expectEqual(@as(usize, 0), (try session.pollDeliveryDetailed(1_300)).published_count);
    try std.testing.expectEqual(@as(u64, 2), session.stats().delivery_orphan_packets);

    const replacement = try srt.encodeData(allocator, .{
        .sequence = 103,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 2,
        .timestamp_microseconds = 1_400,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "replacement",
    });
    defer allocator.free(replacement);
    const replacement_outcome = try session.handleDatagram(
        allocator,
        replacement,
        1_400,
    );
    if (replacement_outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);
    try std.testing.expectEqual(
        @as(usize, 1),
        (try session.pollDeliveryDetailed(1_500)).published_count,
    );
    const stats = session.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.delivery_gap_abandoned_packets);
    try std.testing.expectEqual(@as(u64, 2), stats.delivery_orphan_packets);
    try std.testing.expectEqual(@as(u64, 1), stats.published_packets);
}

test "SRT session discards a partial assembly when abandoning its gap" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var config = testConfig();
    config.gap_abandonment_timeout_us = 100;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();

    const packets = [_]struct {
        sequence: u32,
        position: srt.PacketPosition,
        payload: []const u8,
        delivered_at_us: u64,
    }{
        .{
            .sequence = 100,
            .position = .first,
            .payload = "partial-",
            .delivered_at_us = 1_000,
        },
        .{
            .sequence = 102,
            .position = .last,
            .payload = "tail",
            .delivered_at_us = 1_000,
        },
    };
    for (packets) |packet| {
        const wire = try srt.encodeData(allocator, .{
            .sequence = packet.sequence,
            .position = packet.position,
            .ordered = true,
            .retransmitted = false,
            .encryption = .none,
            .message_number = 1,
            .timestamp_microseconds = 1_000,
            .destination_socket_id = session.config.local_socket_id,
            .payload = packet.payload,
        });
        defer allocator.free(wire);
        const outcome = try session.handleDatagram(
            allocator,
            wire,
            packet.delivered_at_us,
        );
        if (outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);
    }
    const poll = try session.pollDeliveryDetailed(1_200);
    try std.testing.expectEqual(@as(u64, 1), poll.gap_packets_abandoned);
    try std.testing.expectEqual(@as(usize, 0), poll.published_count);
    const stats = session.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.delivery_assembly_discards);
    try std.testing.expectEqual(@as(u64, 1), stats.delivery_orphan_packets);
    try std.testing.expectEqual(@as(u64, 0), stats.published_packets);
}

test "SRT session zero timeout disables gap abandonment" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var config = testConfig();
    config.gap_abandonment_timeout_us = 0;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();

    const continuation = try srt.encodeData(allocator, .{
        .sequence = 101,
        .position = .middle,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1_000,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "queued",
    });
    defer allocator.free(continuation);
    const outcome = try session.handleDatagram(allocator, continuation, 1_000);
    if (outcome.data.ack_wire) |ack_wire| allocator.free(ack_wire);

    const poll = try session.pollDeliveryDetailed(5_000_000);
    try std.testing.expectEqual(@as(u64, 0), poll.gap_packets_abandoned);
    try std.testing.expectEqual(@as(usize, 0), poll.published_count);
    try std.testing.expectEqual(@as(u64, 1), session.stats().delivery_pending_loss_packets);
    try std.testing.expectEqual(
        @as(u64, 0),
        session.stats().delivery_gap_abandoned_packets,
    );
}

test "SRT session packetizes one message with canonical positions" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();
    const payload = try allocator.alloc(u8, 3_000);
    defer allocator.free(payload);
    @memset(payload, 0x5a);

    var frame = try session.enqueueFrame(allocator, .{
        .payload = payload,
        .message_number = 9,
        .timestamp_microseconds = 11_000,
        .enqueued_at_microseconds = 1,
    });
    defer frame.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), frame.packets.len);
    try std.testing.expectEqual(@as(usize, 3), session.sender.outstandingPackets());

    const first = try srt.parseExact(frame.packets[0]);
    const middle = try srt.parseExact(frame.packets[1]);
    const last = try srt.parseExact(frame.packets[2]);
    try std.testing.expectEqual(srt.PacketPosition.first, first.data.position);
    try std.testing.expectEqual(srt.PacketPosition.middle, middle.data.position);
    try std.testing.expectEqual(srt.PacketPosition.last, last.data.position);
    try std.testing.expectEqual(@as(usize, srt.max_payload), first.data.payload.len);
    try std.testing.expectEqual(@as(usize, srt.max_payload), middle.data.payload.len);
    try std.testing.expectEqual(@as(usize, 32), last.data.payload.len);
    try std.testing.expectEqual(@as(u32, 9), first.data.message_number);
    try std.testing.expectEqual(@as(u32, 11_000), first.data.timestamp_microseconds);
}

test "SRT session polls timed-out retransmissions" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.retransmission_timeout_us = 100;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();
    const wire = try session.enqueueOutbound(allocator, .{
        .payload = "reliable",
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 0,
    });
    defer allocator.free(wire);

    var early = try session.pollRetransmissions(allocator, 99);
    defer early.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), early.packets.len);
    var due = try session.pollRetransmissions(allocator, 100);
    defer due.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), due.packets.len);
    const parsed = try srt.parseExact(due.packets[0]);
    try std.testing.expect(parsed.data.retransmitted);
}

test "SRT session schedules keepalive and reports shutdown" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.keepalive_interval_us = 100;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();

    try std.testing.expectEqual(@as(?u64, 100), session.nextTimerDeadlineUs());
    try std.testing.expect((try session.pollKeepalive(allocator, 99)) == null);
    const keepalive = (try session.pollKeepalive(allocator, 100)).?;
    defer allocator.free(keepalive);
    try std.testing.expectEqual(@as(?u64, 200), session.nextTimerDeadlineUs());
    const parsed_keepalive = try srt.parseExact(keepalive);
    try std.testing.expectEqual(srt.ControlType.keepalive, parsed_keepalive.control.control_type);
    try std.testing.expectEqual(session.config.peer_socket_id, parsed_keepalive.control.destination_socket_id);

    const local_shutdown = (try session.renderShutdown(allocator, 120)).?;
    defer allocator.free(local_shutdown);
    const parsed_shutdown = try srt.parseExact(local_shutdown);
    try std.testing.expectEqual(srt.ControlType.shutdown, parsed_shutdown.control.control_type);
    try std.testing.expectEqual(session.config.peer_socket_id, parsed_shutdown.control.destination_socket_id);
    try std.testing.expect((try session.renderShutdown(allocator, 121)) == null);

    const peer_keepalive = try srt.encodeControl(allocator, .{
        .control_type = .keepalive,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 150,
        .destination_socket_id = session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(peer_keepalive);
    const keepalive_outcome = try session.handleDatagram(allocator, peer_keepalive, 150);
    try std.testing.expect(keepalive_outcome == .keepalive);
    try std.testing.expectEqual(@as(?u64, 250), session.nextTimerDeadlineUs());
    try std.testing.expect((try session.pollKeepalive(allocator, 249)) == null);

    const shutdown = try srt.encodeControl(allocator, .{
        .control_type = .shutdown,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 151,
        .destination_socket_id = session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(shutdown);
    const shutdown_outcome = try session.handleDatagram(allocator, shutdown, 151);
    try std.testing.expect(shutdown_outcome == .shutdown);
    try std.testing.expect(session.shutdownReceived());
    try std.testing.expectEqual(@as(?u64, null), session.nextTimerDeadlineUs());
    try std.testing.expect((try session.pollKeepalive(allocator, 1_000)) == null);
}

test "SRT session feeds ACK RTT and NAK loss into congestion control" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();
    const ack = try flow.encodeAck(allocator, .{
        .kind = .small,
        .ack_number = 0,
        .timestamp_microseconds = 1,
        .destination_socket_id = session.config.local_socket_id,
        .cif = .{
            .last_acknowledged_sequence = 99,
            .rtt_microseconds = 50_000,
            .rtt_variance_microseconds = 10_000,
            .available_buffer_packets = 128,
        },
    });
    defer allocator.free(ack);
    _ = try session.handleDatagram(allocator, ack, 100);
    try std.testing.expectEqual(@as(u32, 50_000), session.srtt().?);
    try std.testing.expectEqual(@as(u32, 150_000), session.retransmissionTimeout());
    try std.testing.expectEqual(@as(u32, 33), session.congestion_controller.window_packets);

    const nak = try flow.encodeNakPacket(allocator, 2, session.config.local_socket_id, &.{
        .{ .first = 100, .last = 100 },
    });
    defer allocator.free(nak);
    _ = try session.handleDatagram(allocator, nak, 200);
    try std.testing.expectEqual(@as(u32, 16), session.congestion_controller.window_packets);
    session.noteSendTimeout();
    try std.testing.expectEqual(@as(u32, 2), session.congestion_controller.window_packets);
}

test "SRT session estimates RTT from acknowledged send timestamps" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();
    const wire = try session.enqueueOutbound(allocator, .{
        .payload = "timed",
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 1_000,
    });
    defer allocator.free(wire);
    const ack = try flow.encodeAck(allocator, .{
        .kind = .light,
        .ack_number = 0,
        .timestamp_microseconds = 6_000,
        .destination_socket_id = session.config.local_socket_id,
        .cif = .{ .last_acknowledged_sequence = 100 },
    });
    defer allocator.free(ack);
    _ = try session.handleDatagram(allocator, ack, 6_000);
    try std.testing.expectEqual(@as(u32, 5_000), session.srtt().?);
    try std.testing.expectEqual(@as(u32, 20_000), session.retransmissionTimeout());
}

test "SRT session measures RTT from ACKACK" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.ack_mode = .full;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();
    const data = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "x",
    });
    defer allocator.free(data);
    const data_outcome = try session.handleDatagram(allocator, data, 100);
    defer allocator.free(data_outcome.data.ack_wire.?);
    const ack = try flow.parseAck(data_outcome.data.ack_wire.?);
    try std.testing.expectEqual(flow.AckKind.full, ack.kind);
    try std.testing.expectEqual(@as(u32, 1), ack.ack_number);

    const ack_ack = try flow.encodeAckAck(
        allocator,
        ack.ack_number,
        5_100,
        session.config.local_socket_id,
    );
    defer allocator.free(ack_ack);
    const ack_ack_outcome = try session.handleDatagram(allocator, ack_ack, 5_100);
    try std.testing.expectEqual(@as(u32, 1), ack_ack_outcome.ack_acked);
    try std.testing.expectEqual(@as(u32, 5_000), session.srtt().?);
    try std.testing.expectEqual(@as(u64, 1), session.ack_ack_samples);
}

test "SRT session batches ACKs by packet count and interval" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.ack_every_packets = 3;
    config.ack_interval_us = 1_000;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();

    const sequences = [_]u32{ 100, 101, 102, 103, 104 };
    const times = [_]u64{ 100, 200, 300, 1_400, 2_500 };
    for (sequences, times) |sequence, now_us| {
        const wire = try srt.encodeData(allocator, .{
            .sequence = sequence,
            .position = .single,
            .ordered = true,
            .retransmitted = false,
            .encryption = .none,
            .message_number = sequence,
            .timestamp_microseconds = @truncate(now_us),
            .destination_socket_id = session.config.local_socket_id,
            .payload = "x",
        });
        defer allocator.free(wire);
        const outcome = try session.handleDatagram(allocator, wire, now_us);
        if (outcome.data.ack_wire) |ack| {
            allocator.free(ack);
        }
        const expected_ack = sequence == 100 or sequence == 103 or sequence == 104;
        try std.testing.expectEqual(expected_ack, outcome.data.ack_wire != null);
    }
}

test "SRT session polls interval-delayed ACKs without new data" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.ack_every_packets = 100;
    config.ack_interval_us = 1_000;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();
    for ([_]u32{ 100, 101 }, [_]u64{ 100, 200 }) |sequence, now_us| {
        const wire = try srt.encodeData(allocator, .{
            .sequence = sequence,
            .position = .single,
            .ordered = true,
            .retransmitted = false,
            .encryption = .none,
            .message_number = sequence,
            .timestamp_microseconds = @truncate(now_us),
            .destination_socket_id = session.config.local_socket_id,
            .payload = "x",
        });
        defer allocator.free(wire);
        const outcome = try session.handleDatagram(allocator, wire, now_us);
        if (outcome.data.ack_wire) |ack| allocator.free(ack);
    }
    try std.testing.expect((try session.pollAck(allocator, 1_099)) == null);
    const delayed = (try session.pollAck(allocator, 1_100)).?;
    defer allocator.free(delayed);
    const ack = try flow.parseAck(delayed);
    try std.testing.expectEqual(@as(u32, 101), ack.cif.last_acknowledged_sequence);
    try std.testing.expect((try session.pollAck(allocator, 2_000)) == null);
}

test "SRT session adapts ACK frequency from RTT and loss" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var config = testConfig();
    config.adaptive_ack = true;
    var session = try SrtMediaSession.init(allocator, &producer, config);
    defer session.deinit();
    const ack = try flow.encodeAck(allocator, .{
        .kind = .small,
        .ack_number = 0,
        .timestamp_microseconds = 1,
        .destination_socket_id = session.config.local_socket_id,
        .cif = .{
            .last_acknowledged_sequence = 99,
            .rtt_microseconds = 20_000,
        },
    });
    defer allocator.free(ack);
    _ = try session.handleDatagram(allocator, ack, 2);
    try std.testing.expectEqual(@as(u32, 5), session.ack_frequency_controller.?.every_packets);
    try std.testing.expectEqual(@as(u32, 7_500), session.ack_frequency_controller.?.interval_us);
    const nak = try flow.encodeNakPacket(allocator, 3, session.config.local_socket_id, &.{
        .{ .first = 100, .last = 100 },
    });
    defer allocator.free(nak);
    _ = try session.handleDatagram(allocator, nak, 4);
    try std.testing.expectEqual(@as(u32, 1), session.ack_frequency_controller.?.every_packets);
    try std.testing.expectEqual(@as(u32, 1_000), session.ack_frequency_controller.?.interval_us);
}

test "SRT session reports peer errors, congestion and drop requests" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var session = try SrtMediaSession.init(allocator, &producer, testConfig());
    defer session.deinit();
    const before_window = session.congestion_controller.window_packets;

    const congestion = try srt.encodeControl(allocator, .{
        .control_type = .congestion_warning,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 2,
        .destination_socket_id = session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(congestion);
    const congestion_outcome = try session.handleDatagram(allocator, congestion, 2);
    try std.testing.expect(congestion_outcome == .congestion_warning);
    try std.testing.expect(session.congestion_controller.window_packets < before_window);

    for (0..3) |index| {
        const queued = try session.enqueueOutbound(allocator, .{
            .payload = "drop",
            .position = .single,
            .ordered = true,
            .message_number = @intCast(index + 1),
            .timestamp_microseconds = @intCast(index),
            .enqueued_at_microseconds = 2,
        });
        allocator.free(queued);
    }

    const loss_payload = try flow.encodeNakRanges(allocator, &.{
        .{ .first = 100, .last = 101 },
    });
    defer allocator.free(loss_payload);
    const drop = try srt.encodeControl(allocator, .{
        .control_type = .drop_request,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 3,
        .destination_socket_id = session.config.local_socket_id,
        .payload = loss_payload,
    });
    defer allocator.free(drop);
    const drop_outcome = try session.handleDatagram(allocator, drop, 3);
    try std.testing.expectEqual(@as(u64, 2), drop_outcome.drop_request.requested);
    try std.testing.expectEqual(@as(usize, 2), drop_outcome.drop_request.dropped);
    try std.testing.expectEqual(@as(usize, 1), session.sender.outstandingPackets());

    const peer_error = try srt.encodeControl(allocator, .{
        .control_type = .peer_error,
        .subtype = 0,
        .type_specific_info = 7,
        .timestamp_microseconds = 4,
        .destination_socket_id = session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(peer_error);
    const peer_outcome = try session.handleDatagram(allocator, peer_error, 4);
    try std.testing.expectEqual(@as(u32, 7), peer_outcome.peer_error);
    try std.testing.expectEqual(@as(?u32, 7), session.peerErrorReceived());
    try std.testing.expect((try session.pollKeepalive(allocator, 20_000_000)) == null);
    try std.testing.expect((try session.renderShutdown(allocator, 20_000_000)) == null);
    const late_data = try srt.encodeData(allocator, .{
        .sequence = session.config.receiver_initial_sequence,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .destination_socket_id = session.config.local_socket_id,
        .payload = "late",
    });
    defer allocator.free(late_data);
    const late_outcome = try session.handleDatagram(allocator, late_data, 5);
    try std.testing.expect(late_outcome == .ignored);
    try std.testing.expectEqual(@as(u64, 0), session.stats().received_packets);
}
