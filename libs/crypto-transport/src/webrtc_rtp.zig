const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const protocols = @import("rivulet-protocols");
const h264_pkg = @import("rivulet_rtp_h264");
const rtp_pkg = @import("rivulet_rtp");
const feedback = rtp_pkg.rtcp.feedback;
const rtx_mod = rtp_pkg.rtx;
const extension_map = rtp_pkg.extension_map;
const rtp_extensions = rtp_pkg.header_extensions;
const twcc_mod = rtp_pkg.rtcp.twcc;
const rtp = protocols.rtsp.rtp;
const rtcp = protocols.rtsp.rtcp;

/// A direct RTP/RTCP datagram core for WebRTC media. DTLS/SRTP decryption is a
/// future layer; today the caller supplies already-decrypted RTP datagrams.
pub const WebRtcRtpError = core.Error || std.mem.Allocator.Error ||
    rtp.Error || rtcp.Error || error{
    UnknownPayloadType,
    UnexpectedSsrc,
    UnknownTrack,
    MissingSsrc,
    PacketTooLarge,
    NoReceiverStats,
    NoFeedback,
    NoSenderStats,
    RtxNotConfigured,
    CachedPacketNotFound,
    InvalidRtx,
};

pub const max_tracks = 16;
pub const max_h264_frame_bytes = h264_pkg.max_frame_bytes;
pub const max_reorder_packets = h264_pkg.max_reorder_packets;
pub const max_reorder_bytes = h264_pkg.max_reorder_bytes;
pub const max_rtx_cache_packets = 256;
pub const max_rtx_cache_bytes = 512 * 1024;

pub const PayloadCodec = enum(u8) {
    generic,
    h264,
};

pub const DatagramKind = enum(u8) {
    rtp,
    rtcp,
    unknown,
};

pub const Binding = struct {
    track_id: u16,
    payload_type: u7,
    clock_rate: u32,
    codec: PayloadCodec = .generic,
    remote_ssrc: ?u32 = null,
    initial_sequence: u16 = 0,
    next_sequence: u16 = 0,
    h264: ?h264_pkg.Reassembler = null,
    receive_stats: ?ReceiveStats = null,
    send_stats: ?SendStats = null,
    /// RFC 4588 RTX mapping. Requires `remote_ssrc` to identify the original
    /// stream because RTX packets carry only the original RTP payload and OSN.
    rtx: ?RtxBinding = null,
    rtx_cache: ?RtxCache = null,
    extension_map: ?extension_map.Config = null,
    extension_builder: ?extension_map.Builder = null,

    pub fn matches(self: *const Binding, packet: *const rtp.Packet) bool {
        if (self.payload_type != packet.payload_type) return false;
        if (self.remote_ssrc) |ssrc| return ssrc == packet.ssrc;
        return true;
    }
};

pub const RtxBinding = struct {
    payload_type: u7,
    ssrc: u32,
    initial_sequence: u16 = 0,
    next_sequence: u16 = 0,
};

const ReceiveStats = struct {
    base_extended: u32 = 0,
    highest_extended: u32 = 0,
    received: u32 = 0,
    duplicate_packets: u64 = 0,
    recent_mask: u64 = 0,
    jitter: u32 = 0,
    previous_transit: ?u32 = null,
    last_transport_sequence: ?u16 = null,
    transport_base_sequence: ?u16 = null,
    transport_received_mask: u64 = 0,
    transport_packets: u64 = 0,
    transport_duplicates: u64 = 0,
};

pub const TransportWideStats = struct {
    last_sequence: ?u16,
    packets: u64,
    duplicates: u64,
};

const SendStats = struct {
    packet_count: u32 = 0,
    octet_count: u32 = 0,
    last_rtp_timestamp: u32 = 0,
};

const CachedRtp = struct {
    sequence: u16,
    wire: []u8,
};

const RtxCache = struct {
    packets: std.ArrayListUnmanaged(CachedRtp) = .empty,
    bytes: usize = 0,

    fn deinit(self: *RtxCache, allocator: std.mem.Allocator) void {
        for (self.packets.items) |packet| allocator.free(packet.wire);
        self.packets.deinit(allocator);
        self.* = undefined;
    }
};

pub const OwnedRtpPacket = struct {
    packet: rtp.Outbound,
    payload: []u8,
    extension_storage: ?[]u8 = null,

    pub fn deinit(self: *OwnedRtpPacket, allocator: std.mem.Allocator) void {
        if (self.extension_storage) |bytes| allocator.free(bytes);
        allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const PacketizedFrame = struct {
    packets: []OwnedRtpPacket,

    pub fn deinit(self: *PacketizedFrame, allocator: std.mem.Allocator) void {
        for (self.packets) |*packet| packet.deinit(allocator);
        allocator.free(self.packets);
        self.* = undefined;
    }
};

const OwnedExtension = struct {
    profile: u16,
    bytes: []u8,
};

pub const RtcpKind = enum(u8) {
    sender_report,
    receiver_report,
    source_description,
    bye,
    application,
    unknown,
};

pub const RtcpSummary = struct {
    kind: RtcpKind,
    source_ssrc: u32,
    count: usize,
};

pub const PublishOutcome = enum(u8) {
    published,
    published_keyframe,
    buffered,
    duplicate,
    rtcp,
    unknown,
};

pub const WebRtcRtpTransport = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    tracks: []media.Track,
    bindings: []Binding,
    owned_extension_mids: std.ArrayListUnmanaged([]u8) = .empty,
    next_frame_sequence: u64 = 1,
    published_packets: u64 = 0,
    published_keyframe_packets: u64 = 0,
    rtcp_packets: u64 = 0,
    unknown_packets: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        tracks: []const media.Track,
        bindings: []const Binding,
    ) WebRtcRtpError!WebRtcRtpTransport {
        if (bindings.len == 0 or bindings.len > max_tracks) return error.OutOfCapacity;
        var seen_payload_types: [max_tracks]u7 = undefined;
        var seen_track_ids: [max_tracks]u16 = undefined;
        for (bindings, 0..) |binding, index| {
            if (binding.clock_rate == 0 or binding.remote_ssrc == 0) return error.InvalidArgument;
            if (binding.rtx != null and binding.remote_ssrc == null) {
                return error.InvalidArgument;
            }
            for (seen_payload_types[0..index]) |previous| {
                if (previous == binding.payload_type) return error.OutOfCapacity;
            }
            for (seen_track_ids[0..index]) |previous| {
                if (previous == binding.track_id) return error.InvalidArgument;
            }
            seen_payload_types[index] = binding.payload_type;
            seen_track_ids[index] = binding.track_id;
        }
        const owned = try allocator.dupe(Binding, bindings);
        errdefer allocator.free(owned);
        for (owned) |*binding| {
            binding.next_sequence = binding.initial_sequence;
            binding.h264 = null;
        }
        for (owned) |*binding| {
            if (binding.rtx) |*rtx| {
                if (rtx.ssrc == 0 or rtx.payload_type == 0) return error.InvalidArgument;
                rtx.next_sequence = rtx.initial_sequence;
            }
            if (binding.extension_map) |config| {
                binding.extension_builder = extension_map.Builder.init(config) catch {
                    return error.InvalidArgument;
                };
            }
        }
        const owned_tracks = try allocator.dupe(media.Track, tracks);
        errdefer allocator.free(owned_tracks);
        return .{
            .allocator = allocator,
            .producer = producer,
            .tracks = owned_tracks,
            .bindings = owned,
        };
    }

    pub fn deinit(self: *WebRtcRtpTransport) void {
        for (self.owned_extension_mids.items) |mid| self.allocator.free(mid);
        self.owned_extension_mids.deinit(self.allocator);
        for (self.bindings) |*binding| {
            if (binding.h264) |*reassembler| reassembler.deinit();
            if (binding.rtx_cache) |*cache| cache.deinit(self.allocator);
        }
        self.allocator.free(self.bindings);
        self.allocator.free(self.tracks);
        self.* = undefined;
    }

    pub fn setPayloadTypeForTrack(
        self: *WebRtcRtpTransport,
        track_id: u16,
        payload_type: u7,
    ) WebRtcRtpError!void {
        for (self.bindings) |binding| {
            if (binding.track_id != track_id and
                binding.payload_type == payload_type)
            {
                return error.OutOfCapacity;
            }
        }
        for (self.bindings) |*binding| {
            if (binding.track_id != track_id) continue;
            binding.payload_type = payload_type;
            return;
        }
        return error.UnknownTrack;
    }

    /// Installs a bounded RTP header-extension map on one track. The MID is
    /// copied into transport-owned storage so callers may release the parsed
    /// SDP buffer after handling an offer.
    pub fn setExtensionMapForTrack(
        self: *WebRtcRtpTransport,
        track_id: u16,
        config: extension_map.Config,
    ) WebRtcRtpError!void {
        const binding = self.findTrackBinding(track_id) orelse
            return error.UnknownTrack;
        var builder = extension_map.Builder.init(config) catch
            return error.InvalidArgument;
        if (config.mid_id) |_| {
            const owned_mid = try self.allocator.dupe(u8, config.mid);
            errdefer self.allocator.free(owned_mid);
            try self.owned_extension_mids.append(self.allocator, owned_mid);
            var effective = config;
            effective.mid = owned_mid;
            builder.config.mid = owned_mid;
            binding.extension_map = effective;
        } else {
            binding.extension_map = config;
        }
        binding.extension_builder = builder;
    }

    pub fn setMidExtensionForTrack(
        self: *WebRtcRtpTransport,
        track_id: u16,
        mid_id: u8,
        mid: []const u8,
    ) WebRtcRtpError!void {
        const binding = self.findTrackBinding(track_id) orelse
            return error.UnknownTrack;
        var config = binding.extension_map orelse extension_map.Config{};
        config.mid_id = mid_id;
        config.mid = mid;
        try self.setExtensionMapForTrack(track_id, config);
    }

    pub fn classify(input: []const u8) DatagramKind {
        const kind = rtp.classifyMultiplexedPacket(input) catch return .unknown;
        return switch (kind) {
            .rtp => .rtp,
            .rtcp => .rtcp,
        };
    }

    fn findBinding(self: *WebRtcRtpTransport, packet: *const rtp.Packet) ?*Binding {
        for (self.bindings) |*binding| {
            if (binding.payload_type != packet.payload_type) continue;
            return binding;
        }
        return null;
    }

    fn findRtxBinding(self: *WebRtcRtpTransport, packet: *const rtp.Packet) ?*Binding {
        for (self.bindings) |*binding| {
            const rtx = binding.rtx orelse continue;
            if (rtx.payload_type == packet.payload_type and rtx.ssrc == packet.ssrc) {
                return binding;
            }
        }
        return null;
    }

    fn findTrackBinding(self: *WebRtcRtpTransport, track_id: u16) ?*Binding {
        for (self.bindings) |*binding| {
            if (binding.track_id == track_id) return binding;
        }
        return null;
    }

    fn findTrackBindingConst(self: *const WebRtcRtpTransport, track_id: u16) ?*const Binding {
        for (self.bindings) |*binding| {
            if (binding.track_id == track_id) return binding;
        }
        return null;
    }

    pub fn hasTrackBinding(self: *const WebRtcRtpTransport, track_id: u16) bool {
        for (self.bindings) |binding| {
            if (binding.track_id == track_id) return true;
        }
        return false;
    }

    fn buildBindingExtension(
        self: *WebRtcRtpTransport,
        binding: *Binding,
        allocator: std.mem.Allocator,
        wallclock_ns: u64,
    ) WebRtcRtpError!?OwnedExtension {
        _ = self;
        const builder = if (binding.extension_builder) |*value| value else return null;
        const bytes = builder.build(allocator, wallclock_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        return .{
            .profile = builder.config.profile,
            .bytes = bytes,
        };
    }

    /// Maps one Rivulet media frame to a single RTP payload. Fragmentation for
    /// codecs that exceed one datagram is intentionally rejected until their
    /// RFC-specific packetizers are added.
    pub fn packetizeFrame(
        self: *WebRtcRtpTransport,
        frame: *const media.Frame,
        maximum_rtp_payload: usize,
    ) WebRtcRtpError!rtp.Outbound {
        if (frame.presentation.clock_rate == 0) return error.InvalidArgument;
        if (frame.bytes().len == 0 or frame.bytes().len > maximum_rtp_payload) {
            return error.PacketTooLarge;
        }
        const binding = self.findTrackBinding(frame.track_id) orelse return error.UnknownTrack;
        if (binding.clock_rate != frame.presentation.clock_rate) return error.InvalidArgument;
        const ssrc = binding.remote_ssrc orelse return error.MissingSsrc;
        const sequence = binding.next_sequence;
        binding.next_sequence +%= 1;
        return .{
            .marker = frame.flags.ends_access_unit,
            .payload_type = binding.payload_type,
            .sequence = sequence,
            .timestamp = @truncate(frame.presentation.ticks),
            .ssrc = ssrc,
            .payload = frame.bytes(),
        };
    }

    pub fn packetizeOwnedFrame(
        self: *WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
        maximum_rtp_payload: usize,
    ) WebRtcRtpError!OwnedRtpPacket {
        if (frame.presentation.clock_rate == 0) return error.InvalidArgument;
        if (frame.bytes().len == 0 or frame.bytes().len > maximum_rtp_payload) {
            return error.PacketTooLarge;
        }
        const binding = self.findTrackBinding(frame.track_id) orelse return error.UnknownTrack;
        if (binding.clock_rate != frame.presentation.clock_rate) return error.InvalidArgument;
        const ssrc = binding.remote_ssrc orelse return error.MissingSsrc;
        var packets: std.ArrayListUnmanaged(OwnedRtpPacket) = .empty;
        defer packets.deinit(allocator);
        try appendRtpPayload(
            self,
            allocator,
            &packets,
            binding,
            1,
            ssrc,
            @truncate(frame.presentation.ticks),
            frame.bytes(),
            frame.wallclock_ns,
        );
        packets.items[0].packet.marker = frame.flags.ends_access_unit;
        return packets.orderedRemove(0);
    }

    /// Packetizes one H264 access unit into RTP payloads. Bare NAL units and
    /// Annex B start-code framing are accepted; oversized NAL units use FU-A.
    /// This performs structural packetization only and never decodes slices.
    pub fn packetizeH264Frame(
        self: *WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
        maximum_rtp_payload: usize,
        maximum_packets: usize,
    ) WebRtcRtpError!PacketizedFrame {
        if (maximum_rtp_payload < 3 or maximum_packets == 0 or frame.bytes().len == 0) {
            return error.PacketTooLarge;
        }
        const track = self.findTrack(frame.track_id) orelse return error.UnknownTrack;
        if (track.codec != .h264) return error.UnsupportedCodec;
        const binding = self.findTrackBinding(frame.track_id) orelse return error.UnknownTrack;
        if (binding.codec != .h264) return error.UnsupportedCodec;
        if (binding.clock_rate != frame.presentation.clock_rate) return error.InvalidArgument;
        const ssrc = binding.remote_ssrc orelse return error.MissingSsrc;
        const timestamp: u32 = @truncate(frame.presentation.ticks);

        var fragmented = try h264_pkg.fragmentAccessUnit(
            allocator,
            frame.bytes(),
            maximum_rtp_payload,
            maximum_packets,
        );
        defer fragmented.deinit(allocator);
        var packets: std.ArrayListUnmanaged(OwnedRtpPacket) = .empty;
        errdefer {
            for (packets.items) |*packet| packet.deinit(allocator);
            packets.deinit(allocator);
        }
        for (fragmented.payloads) |*fragment| {
            const extension = try self.buildBindingExtension(
                binding,
                allocator,
                frame.wallclock_ns,
            );
            const payload = fragment.bytes;
            fragment.bytes = &.{};
            appendOwnedPacket(
                allocator,
                &packets,
                binding,
                maximum_packets,
                ssrc,
                timestamp,
                payload,
                extension,
            ) catch |err| {
                allocator.free(payload);
                if (extension) |owned| allocator.free(owned.bytes);
                return err;
            };
        }
        if (packets.items.len == 0) return error.ProtocolViolation;
        packets.items[packets.items.len - 1].packet.marker = frame.flags.ends_access_unit;
        return .{ .packets = packets.toOwnedSlice(allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        } };
    }

    /// Publishes an already-decrypted RTP datagram to the Rivulet media pipeline.
    /// The packet payload is copied into a reference-counted Rivulet Packet.
    pub fn publishRtp(self: *WebRtcRtpTransport, input: []const u8) WebRtcRtpError!PublishOutcome {
        return self.publishRtpAtTime(input, null, 0);
    }

    /// Variant for adapters that can convert their monotonic arrival clock into
    /// RTP timestamp units. Supplying it enables RFC 3550 interarrival jitter.
    pub fn publishRtpAt(
        self: *WebRtcRtpTransport,
        input: []const u8,
        arrival_rtp_timestamp: ?u32,
    ) WebRtcRtpError!PublishOutcome {
        return self.publishRtpAtTime(input, arrival_rtp_timestamp, 0);
    }

    /// Variant for adapters that provide both RTP jitter timing and a
    /// monotonic wallclock for downstream pacing and container timing.
    pub fn publishRtpAtTime(
        self: *WebRtcRtpTransport,
        input: []const u8,
        arrival_rtp_timestamp: ?u32,
        wallclock_ns: u64,
    ) WebRtcRtpError!PublishOutcome {
        if (classify(input) != .rtp) return error.ProtocolViolation;
        const packet = try rtp.parse(input);
        if (self.findRtxBinding(&packet)) |rtx_binding| {
            const decoded = rtx_mod.decode(input) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRtx,
            };
            const original_ssrc = rtx_binding.remote_ssrc orelse
                return error.MissingSsrc;
            const original_wire = rtx_mod.reconstruct(
                self.allocator,
                decoded,
                rtx_binding.payload_type,
                original_ssrc,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRtx,
            };
            defer self.allocator.free(original_wire);
            const original = try rtp.parse(original_wire);
            if (original.payload_type != rtx_binding.payload_type or
                original.ssrc != original_ssrc)
            {
                return error.InvalidRtx;
            }
            return self.processRtpPacket(
                rtx_binding,
                &original,
                original_wire,
                arrival_rtp_timestamp,
                wallclock_ns,
            );
        }
        const binding = self.findBinding(&packet) orelse {
            self.unknown_packets += 1;
            return .unknown;
        };
        return self.processRtpPacket(
            binding,
            &packet,
            input,
            arrival_rtp_timestamp,
            wallclock_ns,
        );
    }

    fn processRtpPacket(
        self: *WebRtcRtpTransport,
        binding: *Binding,
        packet: *const rtp.Packet,
        wire: []const u8,
        arrival_rtp_timestamp: ?u32,
        wallclock_ns: u64,
    ) WebRtcRtpError!PublishOutcome {
        if (binding.remote_ssrc == null) {
            binding.remote_ssrc = packet.ssrc;
        } else if (binding.remote_ssrc.? != packet.ssrc) return error.UnexpectedSsrc;
        const duplicate = try updateReceiveStats(
            binding,
            packet.sequence,
            packet.timestamp,
            arrival_rtp_timestamp,
        );
        if (duplicate) return .duplicate;
        try inspectIncomingExtensions(binding, packet);

        if (binding.codec == .h264) {
            return self.publishH264Reordered(
                binding,
                wire,
                wallclock_ns,
            ) catch |err| {
                if (binding.h264) |*reassembler| reassembler.reset();
                return err;
            };
        }

        return self.publishOpaquePacket(packet, binding, wallclock_ns);
    }

    pub fn transportWideStats(
        self: *const WebRtcRtpTransport,
        track_id: u16,
    ) ?TransportWideStats {
        const binding = self.findTrackBindingConst(track_id) orelse return null;
        const stats = binding.receive_stats orelse return null;
        return .{
            .last_sequence = stats.last_transport_sequence,
            .packets = stats.transport_packets,
            .duplicates = stats.transport_duplicates,
        };
    }

    fn publishH264Reordered(
        self: *WebRtcRtpTransport,
        binding: *Binding,
        wire: []const u8,
        wallclock_ns: u64,
    ) WebRtcRtpError!PublishOutcome {
        if (binding.h264 == null) {
            binding.h264 = h264_pkg.Reassembler.init(self.allocator);
        }
        const reassembler = if (binding.h264) |*value|
            value
        else
            return error.InvalidState;
        var completed: std.ArrayListUnmanaged(h264_pkg.AccessUnit) = .empty;
        defer {
            h264_pkg.deinitAccessUnits(
                self.allocator,
                completed.items,
            );
            completed.deinit(self.allocator);
        }
        const feed_result = reassembler.feed(wire, &completed);
        var published = false;
        var keyframe = false;
        for (completed.items) |*unit| {
            self.publishH264AccessUnit(
                unit,
                binding,
                wallclock_ns,
            ) catch |err| {
                reassembler.reset();
                return err;
            };
            if (unit.keyframe) self.published_keyframe_packets += 1;
            published = true;
            if (unit.keyframe) keyframe = true;
        }
        if (feed_result) |_| {
            if (keyframe) return .published_keyframe;
            if (published) return .published;
            return .buffered;
        } else |err| {
            reassembler.reset();
            return err;
        }
    }

    /// Builds one RTCP Receiver Report for every binding that has received RTP.
    /// The encoded compound is ready for SRTCP protection by the session layer.
    pub fn encodeReceiverReport(
        self: *const WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
    ) WebRtcRtpError![]u8 {
        var reports: [max_tracks]rtcp.Report = undefined;
        var count: usize = 0;
        for (self.bindings) |binding| {
            const stats = binding.receive_stats orelse continue;
            if (binding.remote_ssrc == null) continue;
            const expected = stats.highest_extended - stats.base_extended + 1;
            const lost = expected -| stats.received;
            const bounded_lost = @min(lost, 0x7f_ffff);
            const fraction: u8 = if (expected == 0)
                0
            else
                @intCast(@min(@as(u64, bounded_lost) * 256 / expected, 255));
            reports[count] = .{
                .source_ssrc = binding.remote_ssrc.?,
                .fraction_lost = fraction,
                .total_lost = bounded_lost,
                .highest_sequence = stats.highest_extended & 0xffff,
                .jitter = stats.jitter,
                .last_sender_report = 0,
                .delay_since_sender_report = 0,
            };
            count += 1;
        }
        if (count == 0) return error.NoReceiverStats;
        return rtcp.encodeCompound(allocator, &.{
            .{ .receiver_report = .{
                .sender_ssrc = sender_ssrc,
                .reports = reports[0..count],
            } },
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    /// Emits Generic NACK feedback for missing recent packets on one track.
    pub fn encodeNackForTrack(
        self: *const WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        track_id: u16,
        maximum_fcis: usize,
    ) WebRtcRtpError![]u8 {
        if (maximum_fcis == 0 or maximum_fcis > feedback.max_nack_fcis) {
            return error.InvalidArgument;
        }
        const binding = self.findTrackBindingConst(track_id) orelse return error.UnknownTrack;
        const stats = binding.receive_stats orelse return error.NoReceiverStats;
        const media_ssrc = binding.remote_ssrc orelse return error.MissingSsrc;
        const span = @min(stats.highest_extended - stats.base_extended, 63);
        var fcis: [feedback.max_nack_fcis]feedback.NackFci = undefined;
        var count: usize = 0;
        var offset: u32 = 1;
        while (offset <= span) : (offset += 1) {
            const bit = @as(u64, 1) << @intCast(offset);
            if ((stats.recent_mask & bit) != 0) continue;
            if (count >= maximum_fcis) return error.PacketTooLarge;
            fcis[count] = .{
                .packet_id = @truncate(stats.highest_extended - offset),
                .bitmask = 0,
            };
            count += 1;
        }
        if (count == 0) return error.NoFeedback;
        return feedback.encodeNack(
            allocator,
            sender_ssrc,
            media_ssrc,
            fcis[0..count],
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    pub fn recordSentPacket(
        self: *WebRtcRtpTransport,
        track_id: u16,
        payload_length: usize,
        timestamp: u32,
    ) WebRtcRtpError!void {
        const binding = self.findTrackBinding(track_id) orelse return error.UnknownTrack;
        if (binding.send_stats == null) binding.send_stats = .{};
        const stats = if (binding.send_stats) |*value| value else unreachable;
        stats.packet_count +%= 1;
        stats.octet_count +%= @intCast(payload_length);
        stats.last_rtp_timestamp = timestamp;
    }

    pub fn recordSentRtp(
        self: *WebRtcRtpTransport,
        track_id: u16,
        wire: []const u8,
    ) WebRtcRtpError!void {
        const packet = try rtp.parse(wire);
        try self.recordSentPacket(track_id, packet.payload.len, packet.timestamp);
        const binding = self.findTrackBinding(track_id) orelse return error.UnknownTrack;
        if (binding.rtx == null) return;
        if (wire.len > max_rtx_cache_bytes) return error.PacketTooLarge;
        if (binding.rtx_cache == null) binding.rtx_cache = .{};
        const cache = if (binding.rtx_cache) |*value| value else unreachable;
        const owned = self.allocator.dupe(u8, wire) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        errdefer self.allocator.free(owned);
        for (cache.packets.items, 0..) |cached, index| {
            if (cached.sequence != packet.sequence) continue;
            cache.bytes -= cached.wire.len;
            self.allocator.free(cached.wire);
            cache.packets.items[index] = .{ .sequence = packet.sequence, .wire = owned };
            cache.bytes += owned.len;
            return;
        }
        while (cache.packets.items.len >= max_rtx_cache_packets or
            owned.len > max_rtx_cache_bytes -| cache.bytes)
        {
            const evicted = cache.packets.orderedRemove(0);
            cache.bytes -= evicted.wire.len;
            self.allocator.free(evicted.wire);
        }
        try cache.packets.append(self.allocator, .{
            .sequence = packet.sequence,
            .wire = owned,
        });
        cache.bytes += owned.len;
    }

    /// Encapsulates an original RTP packet using the binding RTX configuration.
    /// The returned plaintext RTX packet still requires stream-specific SRTP
    /// protection by the adapter.
    pub fn encodeRtxForTrack(
        self: *WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        track_id: u16,
        original_rtp: []const u8,
    ) WebRtcRtpError![]u8 {
        const binding = self.findTrackBinding(track_id) orelse return error.UnknownTrack;
        const rtx = if (binding.rtx) |*value| value else return error.RtxNotConfigured;
        const wire = rtx_mod.encode(
            allocator,
            original_rtp,
            rtx.next_sequence,
            rtx.ssrc,
            rtx.payload_type,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        rtx.next_sequence +%= 1;
        return wire;
    }

    pub fn encodeRtxForNackTrack(
        self: *WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        track_id: u16,
        original_sequence: u16,
    ) WebRtcRtpError![]u8 {
        const binding = self.findTrackBinding(track_id) orelse return error.UnknownTrack;
        const cache = binding.rtx_cache orelse return error.CachedPacketNotFound;
        var original: ?[]const u8 = null;
        for (cache.packets.items) |cached| {
            if (cached.sequence == original_sequence) {
                original = cached.wire;
                break;
            }
        }
        return self.encodeRtxForTrack(
            allocator,
            track_id,
            original orelse return error.CachedPacketNotFound,
        );
    }

    pub fn encodeRtxForMediaSsrc(
        self: *WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        media_ssrc: u32,
        original_sequence: u16,
    ) WebRtcRtpError![]u8 {
        for (self.bindings) |binding| {
            if (binding.remote_ssrc != null and binding.remote_ssrc.? == media_ssrc) {
                return self.encodeRtxForNackTrack(
                    allocator,
                    binding.track_id,
                    original_sequence,
                );
            }
        }
        return error.UnknownTrack;
    }

    /// Builds one Sender Report per outbound binding with send statistics. The
    /// adapter supplies the NTP wallclock fields and remains responsible for SR
    /// scheduling and SRTCP transmission.
    pub fn encodeSenderReports(
        self: *const WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
    ) WebRtcRtpError![]u8 {
        var packets: [max_tracks]rtcp.Outbound = undefined;
        var count: usize = 0;
        for (self.bindings) |binding| {
            const stats = binding.send_stats orelse continue;
            const sender_ssrc = binding.remote_ssrc orelse continue;
            packets[count] = .{ .sender_report = .{
                .sender_ssrc = sender_ssrc,
                .ntp_msb = ntp_msb,
                .ntp_lsb = ntp_lsb,
                .rtp_timestamp = stats.last_rtp_timestamp,
                .packet_count = stats.packet_count,
                .octet_count = stats.octet_count,
                .reports = &.{},
            } };
            count += 1;
        }
        if (count == 0) return error.NoSenderStats;
        return rtcp.encodeCompound(allocator, packets[0..count]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    /// Emits one Sender Report per outbound binding followed by one SDES packet
    /// carrying a CNAME chunk for each sender SSRC.
    pub fn encodeSenderReportCompound(
        self: *const WebRtcRtpTransport,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
        cname: []const u8,
    ) WebRtcRtpError![]u8 {
        if (cname.len == 0 or cname.len > 255) return error.InvalidArgument;
        var sender_reports: [max_tracks]rtcp.Outbound = undefined;
        var chunks: [max_tracks]rtcp.SourceDescription.Chunk = undefined;
        var items: [max_tracks][1]rtcp.SourceDescription.Chunk.Item = undefined;
        var count: usize = 0;
        for (self.bindings) |binding| {
            const stats = binding.send_stats orelse continue;
            const sender_ssrc = binding.remote_ssrc orelse continue;
            sender_reports[count] = .{ .sender_report = .{
                .sender_ssrc = sender_ssrc,
                .ntp_msb = ntp_msb,
                .ntp_lsb = ntp_lsb,
                .rtp_timestamp = stats.last_rtp_timestamp,
                .packet_count = stats.packet_count,
                .octet_count = stats.octet_count,
                .reports = &.{},
            } };
            items[count][0] = .{ .type = 1, .text = cname };
            chunks[count] = .{ .source_ssrc = sender_ssrc, .items = &items[count] };
            count += 1;
        }
        if (count == 0) return error.NoSenderStats;
        var compound: [max_tracks + 1]rtcp.Outbound = undefined;
        @memcpy(compound[0..count], sender_reports[0..count]);
        compound[count] = .{ .source_description = .{
            .source_ssrc = 0,
            .chunks = chunks[0..count],
        } };
        return rtcp.encodeCompound(allocator, compound[0 .. count + 1]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    fn publishOpaquePacket(
        self: *WebRtcRtpTransport,
        packet: *const rtp.Packet,
        binding: *Binding,
        wallclock_ns: u64,
    ) WebRtcRtpError!PublishOutcome {
        var payload = try net.Packet.allocate(self.allocator, packet.payload.len);
        errdefer payload.release();
        @memcpy(payload.bytes(), packet.payload);
        try self.publishPayload(
            payload,
            binding,
            packet.timestamp,
            packet.marker,
            false,
            wallclock_ns,
        );
        return .published;
    }

    fn publishH264AccessUnit(
        self: *WebRtcRtpTransport,
        unit: *const h264_pkg.AccessUnit,
        binding: *Binding,
        wallclock_ns: u64,
    ) WebRtcRtpError!void {
        const payload = try net.Packet.allocate(
            self.allocator,
            unit.bytes.len,
        );
        errdefer payload.release();
        @memcpy(payload.bytes(), unit.bytes);
        try self.publishPayload(
            payload,
            binding,
            unit.timestamp,
            true,
            unit.keyframe,
            wallclock_ns,
        );
    }

    fn publishPayload(
        self: *WebRtcRtpTransport,
        payload: net.Packet,
        binding: *Binding,
        timestamp: u32,
        ends_access_unit: bool,
        keyframe: bool,
        wallclock_ns: u64,
    ) WebRtcRtpError!void {
        var frame: media.Frame = .{
            .track_id = binding.track_id,
            .sequence = self.next_frame_sequence,
            .presentation = .{
                .ticks = timestamp,
                .clock_rate = binding.clock_rate,
            },
            .duration_ticks = 0,
            .wallclock_ns = wallclock_ns,
            .flags = .{
                .keyframe = keyframe,
                .ends_access_unit = ends_access_unit,
            },
            .payload = payload,
        };
        self.next_frame_sequence += 1;
        self.producer.publish(&frame, self.bindingTrack(binding.track_id)) catch |err| {
            frame.release();
            return err;
        };
        frame.release();
        self.published_packets += 1;
    }

    fn bindingTrack(self: *const WebRtcRtpTransport, track_id: u16) []const media.Track {
        _ = track_id;
        return self.tracks;
    }

    fn findTrack(self: *const WebRtcRtpTransport, track_id: u16) ?*const media.Track {
        for (self.tracks) |*track| {
            if (track.id == track_id) return track;
        }
        return null;
    }

    /// Classifies an RTCP compound datagram without copying it into media.
    pub fn handleRtcp(self: *WebRtcRtpTransport, allocator: std.mem.Allocator, input: []const u8) WebRtcRtpError!?RtcpSummary {
        if (classify(input) != .rtcp) return error.ProtocolViolation;
        var compound = try rtcp.parseCompound(allocator, input);
        defer compound.deinit(allocator);
        if (compound.packets.len == 0) return error.ProtocolViolation;
        self.rtcp_packets += compound.packets.len;
        const first = compound.packets[0];
        return switch (first) {
            .sender_report => |report| .{
                .kind = .sender_report,
                .source_ssrc = report.sender_ssrc,
                .count = report.reports.len,
            },
            .receiver_report => |report| .{
                .kind = .receiver_report,
                .source_ssrc = report.sender_ssrc,
                .count = report.reports.len,
            },
            .source_description => .{
                .kind = .source_description,
                .source_ssrc = 0,
                .count = compound.packets.len,
            },
            .bye => .{
                .kind = .bye,
                .source_ssrc = 0,
                .count = compound.packets.len,
            },
            .application => .{
                .kind = .application,
                .source_ssrc = 0,
                .count = compound.packets.len,
            },
            .unknown => .{
                .kind = .unknown,
                .source_ssrc = 0,
                .count = compound.packets.len,
            },
        };
    }

    pub fn encodeRtp(
        self: *const WebRtcRtpTransport,
        track_id: u16,
        packet: rtp.Outbound,
    ) (WebRtcRtpError || error{WriteFailed})![]u8 {
        var found = false;
        for (self.bindings) |binding| {
            if (binding.track_id == track_id) {
                if (packet.payload_type != binding.payload_type or
                    (binding.remote_ssrc != null and packet.ssrc != binding.remote_ssrc.?))
                {
                    return error.UnexpectedSsrc;
                }
                found = true;
                break;
            }
        }
        if (!found) return error.UnknownTrack;
        return rtp.encode(self.allocator, packet) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }
};

fn appendRtpPayload(
    self: *WebRtcRtpTransport,
    allocator: std.mem.Allocator,
    packets: *std.ArrayListUnmanaged(OwnedRtpPacket),
    binding: *Binding,
    maximum_packets: usize,
    ssrc: u32,
    timestamp: u32,
    bytes: []const u8,
    wallclock_ns: u64,
) WebRtcRtpError!void {
    const payload = allocator.dupe(u8, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    const extension = try self.buildBindingExtension(binding, allocator, wallclock_ns);
    appendOwnedPacket(
        allocator,
        packets,
        binding,
        maximum_packets,
        ssrc,
        timestamp,
        payload,
        extension,
    ) catch |err| {
        allocator.free(payload);
        if (extension) |owned| allocator.free(owned.bytes);
        return err;
    };
}

fn appendOwnedPacket(
    allocator: std.mem.Allocator,
    packets: *std.ArrayListUnmanaged(OwnedRtpPacket),
    binding: *Binding,
    maximum_packets: usize,
    ssrc: u32,
    timestamp: u32,
    payload: []u8,
    extension: ?OwnedExtension,
) WebRtcRtpError!void {
    if (packets.items.len >= maximum_packets) return error.PacketTooLarge;
    const packet: rtp.Outbound = .{
        .marker = false,
        .payload_type = binding.payload_type,
        .sequence = binding.next_sequence,
        .timestamp = timestamp,
        .ssrc = ssrc,
        .payload = payload,
        .extension_profile = if (extension) |owned| owned.profile else 0,
        .extension_bytes = if (extension) |owned| owned.bytes else &.{},
    };
    try packets.append(allocator, .{
        .packet = packet,
        .payload = payload,
        .extension_storage = if (extension) |owned| owned.bytes else null,
    });
    binding.next_sequence +%= 1;
}

fn inspectIncomingExtensions(
    binding: *Binding,
    packet: *const rtp.Packet,
) WebRtcRtpError!void {
    const config = binding.extension_map orelse return;
    const extension = packet.extension orelse return;
    if (extension.profile != config.profile) return error.ProtocolViolation;
    if (config.mid_id) |id| {
        const mid = rtp_extensions.findOneByte(extension.bytes, id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        if (mid) |value| {
            if (!std.mem.eql(u8, value, config.mid)) return error.ProtocolViolation;
        }
    }
    if (config.abs_send_time_id) |id| {
        const absolute = rtp_extensions.findOneByte(extension.bytes, id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        if (absolute) |value| {
            if (value.len != 3) return error.ProtocolViolation;
        }
    }
    if (config.transport_wide_cc_id) |id| {
        const transport = rtp_extensions.findOneByte(extension.bytes, id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        if (transport) |value| {
            if (value.len != 2) return error.ProtocolViolation;
            const stats = if (binding.receive_stats) |*active| active else return error.InvalidState;
            const sequence = std.mem.readInt(u16, value[0..2], .big);
            if (stats.last_transport_sequence == null) {
                stats.last_transport_sequence = sequence;
                stats.transport_base_sequence = sequence;
                stats.transport_received_mask = 1;
                stats.transport_packets = 1;
            } else {
                const highest = stats.last_transport_sequence.?;
                const forward = sequence -% highest;
                if (forward == 0) {
                    stats.transport_duplicates += 1;
                } else if (forward < 0x8000) {
                    if (forward >= 64) {
                        stats.transport_base_sequence = sequence;
                        stats.transport_received_mask = 1;
                    } else {
                        stats.transport_received_mask =
                            (stats.transport_received_mask << @intCast(forward)) | 1;
                        var base = stats.transport_base_sequence.?;
                        while (highest -% base >= 63) base +%= 1;
                        stats.transport_base_sequence = base;
                    }
                    stats.last_transport_sequence = sequence;
                    stats.transport_packets += 1;
                } else {
                    const backward = highest -% sequence;
                    if (backward < 64) {
                        const bit = @as(u64, 1) << @intCast(backward);
                        if ((stats.transport_received_mask & bit) != 0) {
                            stats.transport_duplicates += 1;
                        } else {
                            stats.transport_received_mask |= bit;
                            stats.transport_packets += 1;
                        }
                    } else {
                        stats.transport_duplicates += 1;
                    }
                }
            }
        }
    }
}

pub fn encodeTwccForTrack(
    transport: *const WebRtcRtpTransport,
    allocator: std.mem.Allocator,
    track_id: u16,
    sender_ssrc: u32,
    reference_time: i32,
    feedback_packet_count: u8,
) WebRtcRtpError![]u8 {
    const binding = transport.findTrackBindingConst(track_id) orelse return error.UnknownTrack;
    const stats = binding.receive_stats orelse return error.NoReceiverStats;
    const base = stats.transport_base_sequence orelse return error.NoFeedback;
    const highest = stats.last_transport_sequence orelse return error.NoFeedback;
    const status_count: usize = @as(u16, highest -% base) + 1;
    if (status_count > 64) return error.ProtocolViolation;
    var statuses: [64]u2 = undefined;
    for (0..status_count) |offset| {
        const sequence = base +% @as(u16, @intCast(offset));
        const backward = highest -% sequence;
        const received = (stats.transport_received_mask & (@as(u64, 1) << @intCast(backward))) != 0;
        statuses[offset] = if (received) twcc_mod.symbol_small_delta else twcc_mod.symbol_not_received;
    }
    return twcc_mod.encode(allocator, .{
        .sender_ssrc = sender_ssrc,
        .media_ssrc = binding.remote_ssrc orelse 0,
        .base_sequence = base,
        .reference_time = reference_time,
        .feedback_packet_count = feedback_packet_count,
    }, statuses[0..status_count]) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ProtocolViolation,
    };
}

fn updateReceiveStats(
    binding: *Binding,
    sequence: u16,
    timestamp: u32,
    arrival_rtp_timestamp: ?u32,
) WebRtcRtpError!bool {
    if (binding.receive_stats == null) {
        binding.receive_stats = .{
            .base_extended = sequence,
            .highest_extended = sequence,
            .received = 1,
            .recent_mask = 1,
        };
    } else {
        const stats = if (binding.receive_stats) |*value| value else unreachable;
        const highest_sequence: u16 = @truncate(stats.highest_extended);
        const delta_unsigned = sequence -% highest_sequence;
        const delta_signed: i16 = @bitCast(delta_unsigned);
        if (delta_signed > 0) {
            const delta: u32 = @intCast(delta_signed);
            stats.highest_extended += delta;
            if (delta >= 64) {
                stats.recent_mask = 1;
            } else {
                stats.recent_mask = (stats.recent_mask << @intCast(delta)) | 1;
            }
            stats.received += 1;
        } else if (delta_signed < 0) {
            const offset: u32 = @intCast(-delta_signed);
            if (offset < 64) {
                const bit = @as(u64, 1) << @intCast(offset);
                if ((stats.recent_mask & bit) == 0) {
                    stats.recent_mask |= bit;
                    stats.received += 1;
                } else {
                    stats.duplicate_packets += 1;
                    return true;
                }
            } else {
                stats.duplicate_packets += 1;
                return true;
            }
        } else {
            stats.duplicate_packets += 1;
            return true;
        }
    }
    if (arrival_rtp_timestamp) |arrival| {
        const stats = if (binding.receive_stats) |*value| value else unreachable;
        const transit = arrival -% timestamp;
        if (stats.previous_transit) |previous| {
            const difference = if (transit >= previous) transit - previous else previous - transit;
            if (difference > stats.jitter) stats.jitter += (difference - stats.jitter) / 16;
        }
        stats.previous_transit = transit;
    }
    return false;
}

const CountingConsumer = struct {
    frames: usize = 0,
    video_frames: usize = 0,
    bytes: usize = 0,
    last: [64]u8 = undefined,
    last_len: usize = 0,
    last_keyframe: bool = false,
    last_wallclock_ns: u64 = 0,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = consume,
            },
        };
    }

    fn accepts(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        if (frame.track_id == 1) self.video_frames += 1;
        self.bytes += frame.bytes().len;
        self.last_len = @min(frame.bytes().len, self.last.len);
        @memcpy(self.last[0..self.last_len], frame.bytes()[0..self.last_len]);
        self.last_keyframe = frame.flags.keyframe;
        self.last_wallclock_ns = frame.wallclock_ns;
    }
};

const sample_tracks = [_]media.Track{
    media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    media.Track.init(2, .audio, .opus, .rtp_opus, 48_000),
};

const sample_bindings = [_]Binding{
    .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000 },
    .{ .track_id = 2, .payload_type = 97, .clock_rate = 48_000 },
};

test "WebRTC dynamic extension map owns MID for outbound BUNDLE packets" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    const bindings = [_]Binding{
        .{
            .track_id = 1,
            .payload_type = 102,
            .clock_rate = 90_000,
            .remote_ssrc = 0x7F92_8405,
        },
    };
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    var transport = try WebRtcRtpTransport.init(
        allocator,
        &producer,
        &tracks,
        &bindings,
    );
    defer transport.deinit();

    const temporary_mid = try allocator.dupe(u8, "video-1");
    try transport.setExtensionMapForTrack(1, .{
        .mid_id = 1,
        .mid = temporary_mid,
    });
    @memset(temporary_mid, 0);
    allocator.free(temporary_mid);

    var payload = try net.Packet.allocate(allocator, 4);
    defer payload.release();
    @memcpy(payload.bytes(), "mid!");
    const frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1_000_000,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };
    var packet = try transport.packetizeOwnedFrame(
        allocator,
        &frame,
        1_200,
    );
    defer packet.deinit(allocator);
    const wire = try rtp.encode(allocator, packet.packet);
    defer allocator.free(wire);
    const parsed = try rtp.parse(wire);
    const extension = parsed.extension.?;
    try std.testing.expectEqual(
        @as(u16, rtp_extensions.one_byte_profile),
        extension.profile,
    );
    try std.testing.expectEqualStrings(
        "video-1",
        (try rtp_extensions.findOneByte(extension.bytes, 1)).?,
    );
}

test "WebRTC RTP transport routes direct datagrams into Rivulet media" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &sample_bindings);
    defer transport.deinit();

    const video_wire = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "video-sample",
    });
    defer allocator.free(video_wire);
    try std.testing.expectEqual(DatagramKind.rtp, WebRtcRtpTransport.classify(video_wire));
    try std.testing.expectEqual(PublishOutcome.published, try transport.publishRtp(video_wire));
    try std.testing.expectEqual(PublishOutcome.duplicate, try transport.publishRtp(video_wire));

    const audio_wire = try rtp.encode(allocator, .{
        .payload_type = 97,
        .sequence = 1,
        .timestamp = 48_000,
        .ssrc = 0x8765_4321,
        .payload = "audio-sample",
    });
    defer allocator.free(audio_wire);
    try std.testing.expectEqual(PublishOutcome.published, try transport.publishRtp(audio_wire));

    try std.testing.expectEqual(@as(usize, 2), counting.frames);
    try std.testing.expectEqual(@as(usize, 1), counting.video_frames);
    try std.testing.expectEqual(@as(u64, 2), transport.published_packets);

    const unknown_wire = try rtp.encode(allocator, .{
        .payload_type = 110,
        .sequence = 1,
        .timestamp = 1,
        .ssrc = 9,
        .payload = "x",
    });
    defer allocator.free(unknown_wire);
    try std.testing.expectEqual(PublishOutcome.unknown, try transport.publishRtp(unknown_wire));
    try std.testing.expectEqual(@as(u64, 1), transport.unknown_packets);

    const outbound = try transport.encodeRtp(1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 93_000,
        .ssrc = 0x1234_5678,
        .payload = "outbound",
    });
    defer allocator.free(outbound);
    const outbound_packet = try rtp.parse(outbound);
    try std.testing.expect(outbound_packet.marker);
    try std.testing.expectEqualStrings("outbound", outbound_packet.payload);
}

test "WebRTC RTP transport classifies and summarizes RTCP without media fan-out" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &sample_bindings);
    defer transport.deinit();
    const wire = try rtcp.encodeCompound(allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x1234_5678,
            .reports = &.{
                .{
                    .source_ssrc = 0x8765_4321,
                    .fraction_lost = 0,
                    .total_lost = 0,
                    .highest_sequence = 10,
                    .jitter = 2,
                    .last_sender_report = 0,
                    .delay_since_sender_report = 0,
                },
            },
        } },
    });
    defer allocator.free(wire);
    try std.testing.expectEqual(DatagramKind.rtcp, WebRtcRtpTransport.classify(wire));
    const summary = (try transport.handleRtcp(allocator, wire)).?;
    try std.testing.expectEqual(RtcpKind.receiver_report, summary.kind);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), summary.source_ssrc);
    try std.testing.expectEqual(@as(usize, 1), summary.count);
    try std.testing.expectEqual(@as(usize, 1), transport.rtcp_packets);
}

test "WebRTC RTP transport rejects unknown payload and unexpected SSRC" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &sample_bindings);
    defer transport.deinit();
    const wire = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0xaaaa_aaaa,
        .payload = "x",
    });
    defer allocator.free(wire);
    _ = try transport.publishRtp(wire);
    const conflicting = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 90_001,
        .ssrc = 0xbbbb_bbbb,
        .payload = "y",
    });
    defer allocator.free(conflicting);
    try std.testing.expectError(error.UnexpectedSsrc, transport.publishRtp(conflicting));
}

test "WebRTC H264 packetizer emits single NAL and FU-A packets" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].initial_sequence = 42;
    bindings[0].codec = .h264;
    bindings[0].extension_map = .{
        .mid_id = 1,
        .mid = "video",
        .transport_wide_cc_id = 3,
        .initial_transport_sequence = 900,
    };
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();

    const annex_b = "\x00\x00\x00\x01\x65\x88\x00\x00\x01\x41\x9a";
    var access_payload = try net.Packet.allocate(allocator, annex_b.len);
    defer access_payload.release();
    @memcpy(access_payload.bytes(), annex_b);
    const access_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 0,
        .flags = .{ .ends_access_unit = true },
        .payload = access_payload,
    };
    var access = try transport.packetizeH264Frame(allocator, &access_frame, 1_200, 16);
    defer access.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), access.packets.len);
    try std.testing.expectEqualSlices(u8, &.{ 0x65, 0x88 }, access.packets[0].packet.payload);
    try std.testing.expectEqualSlices(u8, &.{ 0x41, 0x9a }, access.packets[1].packet.payload);
    try std.testing.expectEqual(@as(u16, 42), access.packets[0].packet.sequence);
    try std.testing.expectEqual(@as(u16, 43), access.packets[1].packet.sequence);
    try std.testing.expect(!access.packets[0].packet.marker);
    try std.testing.expect(access.packets[1].packet.marker);
    try std.testing.expectEqualStrings(
        "video",
        (try rtp_extensions.findOneByte(
            access.packets[0].packet.extension_bytes,
            1,
        )).?,
    );
    try std.testing.expectEqual(
        @as(u16, 900),
        std.mem.readInt(
            u16,
            (try rtp_extensions.findOneByte(
                access.packets[0].packet.extension_bytes,
                3,
            )).?[0..2],
            .big,
        ),
    );
    try std.testing.expectEqual(
        @as(u16, 901),
        std.mem.readInt(
            u16,
            (try rtp_extensions.findOneByte(
                access.packets[1].packet.extension_bytes,
                3,
            )).?[0..2],
            .big,
        ),
    );

    const large_nal = [_]u8{ 0x65, 1, 2, 3, 4, 5, 6, 7, 8 };
    var large_payload = try net.Packet.allocate(allocator, large_nal.len);
    defer large_payload.release();
    @memcpy(large_payload.bytes(), &large_nal);
    const large_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 2,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 0,
        .flags = .{ .ends_access_unit = true },
        .payload = large_payload,
    };
    var fragmented = try transport.packetizeH264Frame(allocator, &large_frame, 4, 16);
    defer fragmented.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), fragmented.packets.len);
    try std.testing.expectEqual(@as(u8, 0x7c), fragmented.packets[0].packet.payload[0]);
    try std.testing.expectEqual(@as(u8, 0x85), fragmented.packets[0].packet.payload[1]);
    try std.testing.expectEqual(@as(u8, 0x45), fragmented.packets[3].packet.payload[1]);
    try std.testing.expect(!fragmented.packets[0].packet.marker);
    try std.testing.expect(fragmented.packets[3].packet.marker);
}

test "WebRTC H264 depacketizer reassembles single NAL, FU-A and STAP-A" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].codec = .h264;
    bindings[0].rtx = .{ .payload_type = 97, .ssrc = 0x2222_2222, .initial_sequence = 50 };
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();

    const single_wire = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x65, 0x88, 0x84 },
    });
    defer allocator.free(single_wire);
    try std.testing.expectEqual(PublishOutcome.published_keyframe, try transport.publishRtp(single_wire));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expect(counting.last_keyframe);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 1, 0x65, 0x88, 0x84 }, counting.last[0..7]);

    const fu_first = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 90_300,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x85, 1, 2 },
    });
    defer allocator.free(fu_first);
    try std.testing.expectEqual(PublishOutcome.buffered, try transport.publishRtp(fu_first));
    const fu_last = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 3,
        .timestamp = 90_300,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x45, 3, 4 },
    });
    defer allocator.free(fu_last);
    try std.testing.expectEqual(PublishOutcome.published_keyframe, try transport.publishRtp(fu_last));
    try std.testing.expectEqual(@as(usize, 2), counting.frames);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 3, 4 },
        counting.last[0..9],
    );

    const stap_a = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 4,
        .timestamp = 90_600,
        .ssrc = 0x1234_5678,
        .payload = &.{ 24, 0, 2, 0x67, 0x42, 0, 2, 0x68, 0xce },
    });
    defer allocator.free(stap_a);
    try std.testing.expectEqual(PublishOutcome.published, try transport.publishRtp(stap_a));
    try std.testing.expectEqual(@as(usize, 3), counting.frames);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xce },
        counting.last[0..12],
    );
}

test "WebRTC RTP receive statistics encode a Receiver Report" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();

    const arrivals = [_]u32{ 1_000, 2_010, 3_030 };
    const sequences = [_]u16{ 100, 102, 103 };
    for (sequences, arrivals, 0..) |sequence, arrival, index| {
        const wire = try rtp.encode(allocator, .{
            .marker = true,
            .payload_type = 96,
            .sequence = sequence,
            .timestamp = 1_000 + @as(u32, @intCast(index)) * 1_000,
            .ssrc = 0x1234_5678,
            .payload = "x",
        });
        defer allocator.free(wire);
        _ = try transport.publishRtpAt(wire, arrival);
    }
    const report_wire = try transport.encodeReceiverReport(allocator, 0xabcdef01);
    defer allocator.free(report_wire);
    var compound = try rtcp.parseCompound(allocator, report_wire);
    defer compound.deinit(allocator);
    const report = compound.packets[0].receiver_report;
    try std.testing.expectEqual(@as(u32, 0xabcdef01), report.sender_ssrc);
    try std.testing.expectEqual(@as(usize, 1), report.reports.len);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), report.reports[0].source_ssrc);
    try std.testing.expectEqual(@as(u32, 103), report.reports[0].highest_sequence);
    try std.testing.expectEqual(@as(u32, 1), report.reports[0].total_lost);
    try std.testing.expectEqual(@as(u8, 64), report.reports[0].fraction_lost);
    try std.testing.expectEqual(@as(u32, 1), report.reports[0].jitter);

    const unknown_rtcp = [_]u8{ 0x80, 0xcd, 0x00, 0x00 };
    const unknown_summary = (try transport.handleRtcp(allocator, &unknown_rtcp)).?;
    try std.testing.expectEqual(RtcpKind.unknown, unknown_summary.kind);
}

test "WebRTC RTP receive gaps encode Generic NACK feedback" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();
    const sequences = [_]u16{ 100, 102, 104 };
    for (sequences) |sequence| {
        const wire = try rtp.encode(allocator, .{
            .marker = true,
            .payload_type = 96,
            .sequence = sequence,
            .timestamp = sequence,
            .ssrc = 0x1234_5678,
            .payload = "x",
        });
        defer allocator.free(wire);
        _ = try transport.publishRtp(wire);
    }
    const nack = try transport.encodeNackForTrack(allocator, 0xabcdef01, 1, 8);
    defer allocator.free(nack);
    const parsed = try feedback.parse(nack);
    try std.testing.expectEqual(@as(usize, 2), parsed.nack.fci_count);
    try std.testing.expectEqual(@as(usize, 2), parsed.nack.packet_count);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), parsed.nack.media_ssrc);
}

test "WebRTC H264 reorder buffer drains contiguous FU-A packets" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].codec = .h264;
    bindings[0].rtx = .{ .payload_type = 97, .ssrc = 0x2222_2222, .initial_sequence = 50 };
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();

    const first = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x85, 1, 2 },
    });
    defer allocator.free(first);
    try std.testing.expectEqual(PublishOutcome.buffered, try transport.publishRtp(first));
    const last = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 3,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x45, 5, 6 },
    });
    defer allocator.free(last);
    try std.testing.expectEqual(PublishOutcome.buffered, try transport.publishRtp(last));
    try std.testing.expectEqual(@as(usize, 0), counting.frames);

    const middle = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x05, 3, 4 },
    });
    defer allocator.free(middle);
    const middle_rtx = try rtx_mod.encode(allocator, middle, 50, 0x2222_2222, 97);
    defer allocator.free(middle_rtx);
    try std.testing.expectEqual(PublishOutcome.published_keyframe, try transport.publishRtp(middle_rtx));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6 },
        counting.last[0..11],
    );
}

test "WebRTC H264 reorder skips padding-only RTP without stalling media" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].codec = .h264;
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();

    const first = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 20,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x85, 1, 2 },
    });
    defer allocator.free(first);
    try std.testing.expectEqual(PublishOutcome.buffered, try transport.publishRtp(first));

    const last = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 22,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x45, 5, 6 },
    });
    defer allocator.free(last);
    try std.testing.expectEqual(PublishOutcome.buffered, try transport.publishRtp(last));

    const padding = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 21,
        .timestamp = 12_345,
        .ssrc = 0x1234_5678,
        .payload = &.{},
        .padding_bytes = 4,
    });
    defer allocator.free(padding);
    try std.testing.expectEqual(
        PublishOutcome.published_keyframe,
        try transport.publishRtpAtTime(padding, null, 7_000_000),
    );
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expect(counting.last_keyframe);
    try std.testing.expectEqual(@as(u64, 7_000_000), counting.last_wallclock_ns);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 5, 6 },
        counting.last[0..9],
    );
}

test "WebRTC inbound RTX restores CSRC, extension and marker before publishing" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].codec = .h264;
    bindings[0].rtx = .{
        .payload_type = 97,
        .ssrc = 0x2222_2222,
        .initial_sequence = 50,
    };
    bindings[0].extension_map = .{
        .mid_id = 1,
        .mid = "video",
        .transport_wide_cc_id = 3,
    };
    var transport = try WebRtcRtpTransport.init(
        allocator,
        &producer,
        &sample_tracks,
        &bindings,
    );
    defer transport.deinit();

    const transport_sequence = [_]u8{ 0x00, 0x0a };
    const extension_elements = [_]rtp_extensions.Element{
        .{ .id = 1, .data = "video" },
        .{ .id = 3, .data = &transport_sequence },
    };
    const extension = try rtp_extensions.encodeOneByte(
        allocator,
        &extension_elements,
    );
    defer allocator.free(extension);
    const original = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 5,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .csrc = &.{0x1111_1111},
        .payload = &.{ 0x65, 0x42 },
        .extension_profile = rtp_extensions.one_byte_profile,
        .extension_bytes = extension,
        .padding_bytes = 4,
    });
    defer allocator.free(original);
    const retransmission = try rtx_mod.encode(
        allocator,
        original,
        50,
        0x2222_2222,
        97,
    );
    defer allocator.free(retransmission);

    try std.testing.expectEqual(
        PublishOutcome.published_keyframe,
        try transport.publishRtp(retransmission),
    );
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expect(counting.last_keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 0x42 },
        counting.last[0..6],
    );
    const wide = transport.transportWideStats(1).?;
    try std.testing.expectEqual(@as(?u16, 10), wide.last_sequence);
    try std.testing.expectEqual(@as(u64, 1), wide.packets);
}

test "WebRTC RTP binding encapsulates RTX with monotonic sequence" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1111_1111;
    bindings[0].rtx = .{
        .payload_type = 97,
        .ssrc = 0x2222_2222,
        .initial_sequence = 10,
    };
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();
    const original = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 123,
        .timestamp = 45_000,
        .ssrc = 0x1111_1111,
        .payload = "rtx",
    });
    defer allocator.free(original);
    try transport.recordSentRtp(1, original);
    const nack_rtx = try transport.encodeRtxForNackTrack(allocator, 1, 123);
    defer allocator.free(nack_rtx);
    const nack_decoded = try rtx_mod.decode(nack_rtx);
    const nack_reconstructed = try rtx_mod.reconstruct(
        allocator,
        nack_decoded,
        96,
        0x1111_1111,
    );
    defer allocator.free(nack_reconstructed);
    try std.testing.expectEqualSlices(u8, original, nack_reconstructed);
    const rtx = try transport.encodeRtxForTrack(allocator, 1, original);
    defer allocator.free(rtx);
    const packet = try rtp.parse(rtx);
    try std.testing.expectEqual(@as(u16, 11), packet.sequence);
    try std.testing.expectEqual(@as(u7, 97), packet.payload_type);
    const decoded = try rtx_mod.decode(rtx);
    try std.testing.expectEqual(@as(u16, 123), decoded.original_sequence);
    const reconstructed = try rtx_mod.reconstruct(
        allocator,
        decoded,
        96,
        0x1111_1111,
    );
    defer allocator.free(reconstructed);
    try std.testing.expectEqualSlices(u8, original, reconstructed);
}

test "WebRTC RTX before primary RTP requires configured SSRC association" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();

    var missing_ssrc = sample_bindings;
    missing_ssrc[0].rtx = .{
        .payload_type = 97,
        .ssrc = 0x2222_2222,
        .initial_sequence = 50,
    };
    try std.testing.expectError(
        error.InvalidArgument,
        WebRtcRtpTransport.init(
            allocator,
            &producer,
            &sample_tracks,
            &missing_ssrc,
        ),
    );

    var bindings = sample_bindings;
    bindings[0].remote_ssrc = 0x1234_5678;
    bindings[0].rtx = .{
        .payload_type = 97,
        .ssrc = 0x2222_2222,
        .initial_sequence = 50,
    };
    var transport = try WebRtcRtpTransport.init(
        allocator,
        &producer,
        &sample_tracks,
        &bindings,
    );
    defer transport.deinit();

    const original = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 77,
        .timestamp = 9_000,
        .ssrc = 0x1234_5678,
        .payload = "first-rtx",
    });
    defer allocator.free(original);
    const retransmission = try rtx_mod.encode(
        allocator,
        original,
        50,
        0x2222_2222,
        97,
    );
    defer allocator.free(retransmission);

    try std.testing.expectEqual(
        PublishOutcome.published,
        try transport.publishRtp(retransmission),
    );
    const report_wire = try transport.encodeReceiverReport(allocator, 0xabcdef01);
    defer allocator.free(report_wire);
    var compound = try rtcp.parseCompound(allocator, report_wire);
    defer compound.deinit(allocator);
    const report = compound.packets[0].receiver_report;
    try std.testing.expectEqual(@as(u32, 0x1234_5678), report.reports[0].source_ssrc);
    try std.testing.expectEqual(@as(u32, 77), report.reports[0].highest_sequence);
}

test "WebRTC inbound RTP extracts MID and transport-wide sequence stats" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var bindings = sample_bindings;
    bindings[0].extension_map = .{
        .mid_id = 1,
        .mid = "video",
        .transport_wide_cc_id = 3,
        .initial_transport_sequence = 10,
    };
    var transport = try WebRtcRtpTransport.init(allocator, &producer, &sample_tracks, &bindings);
    defer transport.deinit();
    var extension_builder = try extension_map.Builder.init(bindings[0].extension_map.?);
    const first_extension = try extension_builder.build(allocator, 1_000_000);
    defer allocator.free(first_extension);
    const skipped_extension = try extension_builder.build(allocator, 1_000_000);
    allocator.free(skipped_extension);
    const second_extension = try extension_builder.build(allocator, 1_000_000);
    defer allocator.free(second_extension);
    const third_extension = try extension_builder.build(allocator, 1_000_000);
    defer allocator.free(third_extension);

    const first = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 1,
        .ssrc = 0x1234_5678,
        .payload = "x",
        .extension_profile = rtp_extensions.one_byte_profile,
        .extension_bytes = first_extension,
    });
    defer allocator.free(first);
    const second = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 2,
        .ssrc = 0x1234_5678,
        .payload = "y",
        .extension_profile = rtp_extensions.one_byte_profile,
        .extension_bytes = second_extension,
    });
    defer allocator.free(second);
    const third = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 3,
        .timestamp = 3,
        .ssrc = 0x1234_5678,
        .payload = "z",
        .extension_profile = rtp_extensions.one_byte_profile,
        .extension_bytes = third_extension,
    });
    defer allocator.free(third);
    _ = try transport.publishRtp(first);
    _ = try transport.publishRtp(second);
    _ = try transport.publishRtp(third);
    const stats = transport.transportWideStats(1).?;
    try std.testing.expectEqual(@as(?u16, 13), stats.last_sequence);
    try std.testing.expectEqual(@as(u64, 3), stats.packets);
    try std.testing.expectEqual(@as(u64, 0), stats.duplicates);
    const twcc = try encodeTwccForTrack(&transport, allocator, 1, 99, 4, 7);
    defer allocator.free(twcc);
    const summary = try twcc_mod.parse(twcc);
    try std.testing.expectEqual(@as(u16, 10), summary.base_sequence);
    try std.testing.expectEqual(@as(u16, 4), summary.status_count);
    try std.testing.expectEqual(@as(usize, 3), summary.received_count);
    try std.testing.expectEqual(@as(usize, 1), summary.missing_count);
}

test "RTP transport rebinds negotiated payload type for a track" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]Binding{.{
        .track_id = 1,
        .payload_type = 96,
        .clock_rate = 90_000,
        .codec = .h264,
    }};
    var transport = try WebRtcRtpTransport.init(
        allocator,
        &producer,
        &tracks,
        &bindings,
    );
    defer transport.deinit();
    try transport.setPayloadTypeForTrack(1, 102);
    try std.testing.expectEqual(@as(u7, 102), transport.bindings[0].payload_type);
    try std.testing.expectError(
        error.UnknownTrack,
        transport.setPayloadTypeForTrack(2, 103),
    );
}
