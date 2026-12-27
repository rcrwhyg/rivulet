const std = @import("std");

pub const TransportError = error{
    ProtocolViolation,
    UnsupportedTransport,
    UnsupportedDelivery,
    UnsupportedMode,
    InvalidPort,
    InvalidPortPair,
    InvalidChannelPair,
    ChannelUnavailable,
    DuplicateParameter,
    MissingClientPorts,
    ServerPortsUnavailable,
    ProtocolDenied,
};

pub const Protocol = enum(u8) {
    rtp_avp_udp,
    rtp_avp_tcp,
    rtp_avpf_udp,
    rtp_avpf_tcp,

    pub fn label(self: Protocol) []const u8 {
        return switch (self) {
            .rtp_avp_udp => "RTP/AVP/UDP",
            .rtp_avp_tcp => "RTP/AVP/TCP",
            .rtp_avpf_udp => "RTP/AVPF/UDP",
            .rtp_avpf_tcp => "RTP/AVPF/TCP",
        };
    }

    pub fn parse(text: []const u8) ?Protocol {
        if (std.ascii.eqlIgnoreCase(text, "RTP/AVP/UDP")) return .rtp_avp_udp;
        if (std.ascii.eqlIgnoreCase(text, "RTP/AVP/TCP")) return .rtp_avp_tcp;
        if (std.ascii.eqlIgnoreCase(text, "RTP/AVPF/UDP")) return .rtp_avpf_udp;
        if (std.ascii.eqlIgnoreCase(text, "RTP/AVPF/TCP")) return .rtp_avpf_tcp;
        if (std.ascii.eqlIgnoreCase(text, "RTP/AVP")) return .rtp_avp_udp;
        return null;
    }

    pub fn isTcp(self: Protocol) bool {
        return self == .rtp_avp_tcp or self == .rtp_avpf_tcp;
    }
};

pub const Delivery = enum(u8) {
    unicast,
    multicast,
};

pub const Mode = enum(u8) {
    play,
    record,
    consume,

    pub fn parse(text: []const u8) ?Mode {
        if (std.ascii.eqlIgnoreCase(text, "play")) return .play;
        if (std.ascii.eqlIgnoreCase(text, "record")) return .record;
        if (std.ascii.eqlIgnoreCase(text, "consume")) return .consume;
        return null;
    }

    pub fn label(self: Mode) []const u8 {
        return @tagName(self);
    }
};

pub const PortPair = struct {
    rtp: u16,
    rtcp: u16,

    pub fn render(self: PortPair, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{d}-{d}", .{ self.rtp, self.rtcp });
    }
};

pub const Offer = struct {
    protocol: Protocol,
    delivery: Delivery = .unicast,
    client_ports: ?PortPair = null,
    server_ports: ?PortPair = null,
    interleaved: ?PortPair = null,
    mode: ?Mode = null,
    ssrc: ?u32 = null,
    unknown_parameters: u16 = 0,

    pub fn parse(header: []const u8) TransportError!Offer {
        var iterator = std.mem.splitScalar(u8, header, ';');
        const raw_protocol = iterator.next() orelse
            return error.ProtocolViolation;
        const protocol_text = std.mem.trim(u8, raw_protocol, " \t");
        const protocol = Protocol.parse(protocol_text) orelse return error.UnsupportedTransport;
        var offer: Offer = .{ .protocol = protocol };
        var seen_unicast = false;
        var seen_multicast = false;
        var seen_client = false;
        var seen_server = false;
        var seen_interleaved = false;
        var seen_mode = false;
        var seen_ssrc = false;

        while (iterator.next()) |raw_parameter| {
            const parameter = std.mem.trim(u8, raw_parameter, " \t");
            if (parameter.len == 0) continue;
            const equals = std.mem.indexOfScalar(u8, parameter, '=');
            const key = std.mem.trim(u8, parameter[0 .. equals orelse parameter.len], " \t");
            const value = if (equals) |index|
                std.mem.trim(u8, parameter[index + 1 ..], " \t")
            else
                "";

            if (std.ascii.eqlIgnoreCase(key, "unicast")) {
                if (equals != null or seen_unicast or seen_multicast) {
                    return error.DuplicateParameter;
                }
                seen_unicast = true;
                offer.delivery = .unicast;
            } else if (std.ascii.eqlIgnoreCase(key, "multicast")) {
                if (equals != null or seen_multicast or seen_unicast) {
                    return error.DuplicateParameter;
                }
                seen_multicast = true;
                offer.delivery = .multicast;
            } else if (std.ascii.eqlIgnoreCase(key, "client_port")) {
                if (seen_client) return error.DuplicateParameter;
                offer.client_ports = try parsePortPair(value);
                seen_client = true;
            } else if (std.ascii.eqlIgnoreCase(key, "server_port")) {
                if (seen_server) return error.DuplicateParameter;
                offer.server_ports = try parsePortPair(value);
                seen_server = true;
            } else if (std.ascii.eqlIgnoreCase(key, "interleaved")) {
                if (seen_interleaved) return error.DuplicateParameter;
                offer.interleaved = try parseChannelPair(value);
                seen_interleaved = true;
                const channels = offer.interleaved.?;
                if (channels.rtp % 2 != 0 or
                    channels.rtcp != nextChannel(@intCast(channels.rtp)))
                {
                    return error.InvalidChannelPair;
                }
            } else if (std.ascii.eqlIgnoreCase(key, "mode")) {
                if (seen_mode) return error.DuplicateParameter;
                offer.mode = Mode.parse(value) orelse return error.UnsupportedMode;
                seen_mode = true;
            } else if (std.ascii.eqlIgnoreCase(key, "ssrc")) {
                if (seen_ssrc) return error.DuplicateParameter;
                const text = if (std.mem.startsWith(u8, value, "\"") and
                    std.mem.endsWith(u8, value, "\""))
                    value[1 .. value.len - 1]
                else
                    value;
                if (text.len == 0 or text.len > 10) return error.ProtocolViolation;
                const base: u8 = if (std.mem.startsWith(u8, text, "0x"))
                    16
                else
                    10;
                offer.ssrc = std.fmt.parseInt(u32, text, base) catch
                    return error.ProtocolViolation;
                seen_ssrc = true;
            } else {
                if (offer.unknown_parameters == std.math.maxInt(u16)) {
                    return error.ProtocolViolation;
                }
                offer.unknown_parameters += 1;
            }
        }

        if (protocol.isTcp() and offer.interleaved == null and offer.client_ports != null) {
            return error.ProtocolViolation;
        }
        return offer;
    }

    pub fn render(self: Offer, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(self.protocol.label());
        try writer.writeAll(";unicast");
        if (self.client_ports) |ports| {
            try writer.writeAll(";client_port=");
            try ports.render(writer);
        }
        if (self.server_ports) |ports| {
            try writer.writeAll(";server_port=");
            try ports.render(writer);
        }
        if (self.interleaved) |channels| {
            try writer.writeAll(";interleaved=");
            try channels.render(writer);
        }
        if (self.mode) |mode| try writer.print(";mode={s}", .{mode.label()});
        if (self.ssrc) |value| try writer.print(";ssrc={x}", .{value});
    }
};

pub const Negotiated = struct {
    protocol: Protocol,
    delivery: Delivery = .unicast,
    client_ports: ?PortPair = null,
    server_ports: ?PortPair = null,
    interleaved: ?PortPair = null,
    mode: Mode = .play,
    response: [192]u8 = @splat(0),
    response_len: u16 = 0,

    pub fn responseSlice(self: *const Negotiated) []const u8 {
        return self.response[0..self.response_len];
    }

    pub fn render(self: *const Negotiated, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(self.protocol.label());
        try writer.writeAll(";unicast");
        if (self.client_ports) |ports| {
            try writer.writeAll(";client_port=");
            try ports.render(writer);
        }
        if (self.server_ports) |ports| {
            try writer.writeAll(";server_port=");
            try ports.render(writer);
        }
        if (self.interleaved) |channels| {
            try writer.writeAll(";interleaved=");
            try channels.render(writer);
        }
        try writer.print(";mode={s}", .{self.mode.label()});
    }

    fn serialize(self: *Negotiated) TransportError!void {
        var writer: std.Io.Writer = .fixed(&self.response);
        self.render(&writer) catch return error.ProtocolViolation;
        if (writer.end > self.response.len) return error.ProtocolViolation;
        self.response_len = @intCast(writer.end);
    }
};

pub const Policy = struct {
    allow_udp: bool = true,
    allow_tcp: bool = true,
    server_ports: ?PortPair = .{ .rtp = 50000, .rtcp = 50001 },
    channel_base: u8 = 0,

    pub fn init(
        allow_udp: bool,
        allow_tcp: bool,
        server_ports: ?PortPair,
        channel_base: u8,
    ) Policy {
        return .{
            .allow_udp = allow_udp,
            .allow_tcp = allow_tcp,
            .server_ports = server_ports,
            .channel_base = channel_base,
        };
    }
};

pub fn negotiate(offer: Offer, policy: Policy) TransportError!Negotiated {
    if (offer.protocol.isTcp()) {
        if (!policy.allow_tcp) return error.ProtocolDenied;
        const channels = offer.interleaved orelse PortPair{
            .rtp = policy.channel_base,
            .rtcp = nextChannel(policy.channel_base),
        };
        if (channels.rtp % 2 != 0 or channels.rtp > 254 or
            channels.rtcp != nextChannel(@intCast(channels.rtp)))
        {
            return error.InvalidChannelPair;
        }
        var negotiated: Negotiated = .{
            .protocol = offer.protocol,
            .delivery = .unicast,
            .interleaved = channels,
            .mode = offer.mode orelse .play,
        };
        try negotiated.serialize();
        return negotiated;
    }

    if (!policy.allow_udp) return error.ProtocolDenied;
    if (offer.delivery != .unicast) return error.UnsupportedDelivery;
    const client_ports = offer.client_ports orelse return error.MissingClientPorts;
    const server_ports = offer.server_ports orelse
        policy.server_ports orelse
        return error.ServerPortsUnavailable;
    var negotiated: Negotiated = .{
        .protocol = offer.protocol,
        .delivery = .unicast,
        .client_ports = client_ports,
        .server_ports = server_ports,
        .mode = offer.mode orelse .play,
    };
    try negotiated.serialize();
    return negotiated;
}

fn nextChannel(channel: u8) u8 {
    return if (channel == 255) 255 else channel + 1;
}

fn parsePortPair(text: []const u8) TransportError!PortPair {
    const separator = std.mem.indexOfScalar(u8, text, '-') orelse return error.InvalidPortPair;
    const rtp = std.fmt.parseInt(u16, text[0..separator], 10) catch return error.InvalidPort;
    const rtcp = std.fmt.parseInt(u16, text[separator + 1 ..], 10) catch return error.InvalidPort;
    if (rtp == 0 or rtcp == 0) return error.InvalidPort;
    return .{ .rtp = rtp, .rtcp = rtcp };
}

fn parseChannelPair(text: []const u8) TransportError!PortPair {
    const separator = std.mem.indexOfScalar(u8, text, '-') orelse return error.InvalidChannelPair;
    const rtp = std.fmt.parseInt(u16, text[0..separator], 10) catch return error.InvalidChannelPair;
    const rtcp = std.fmt.parseInt(u16, text[separator + 1 ..], 10) catch
        return error.InvalidChannelPair;
    if (rtp > 255 or rtcp > 255) return error.InvalidChannelPair;
    return .{ .rtp = @intCast(rtp), .rtcp = @intCast(rtcp) };
}

test "transport offer parser accepts UDP, TCP, mode and SSRC" {
    const udp = try Offer.parse("RTP/AVP/UDP;unicast;client_port=40000-40001;mode=play");
    try std.testing.expectEqual(Protocol.rtp_avp_udp, udp.protocol);
    try std.testing.expectEqual(Delivery.unicast, udp.delivery);
    try std.testing.expectEqual(@as(u16, 40000), udp.client_ports.?.rtp);
    try std.testing.expectEqual(@as(u16, 40001), udp.client_ports.?.rtcp);
    try std.testing.expectEqual(Mode.play, udp.mode.?);

    const tcp = try Offer.parse("RTP/AVP/TCP;unicast;interleaved=0-1;SSRC=\"1234\"");
    try std.testing.expectEqual(Protocol.rtp_avp_tcp, tcp.protocol);
    try std.testing.expectEqual(@as(u8, 0), tcp.interleaved.?.rtp);
    try std.testing.expectEqual(@as(u8, 1), tcp.interleaved.?.rtcp);
    try std.testing.expectEqual(@as(u32, 1234), tcp.ssrc.?);
}

test "transport negotiation renders deterministic UDP and TCP responses" {
    const udp_offer = try Offer.parse("RTP/AVP/UDP;unicast;client_port=40000-40001");
    var udp = try negotiate(udp_offer, .{ .server_ports = .{ .rtp = 50000, .rtcp = 50001 } });
    var text: [192]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&text);
    try udp.render(&writer);
    try std.testing.expectEqualStrings(
        "RTP/AVP/UDP;unicast;client_port=40000-40001;server_port=50000-50001;mode=play",
        writer.buffered(),
    );

    const tcp_offer = try Offer.parse("RTP/AVP/TCP;unicast;interleaved=2-3;mode=play");
    var tcp = try negotiate(tcp_offer, .{});
    var tcp_text: [192]u8 = undefined;
    var tcp_writer: std.Io.Writer = .fixed(&tcp_text);
    try tcp.render(&tcp_writer);
    try std.testing.expectEqualStrings(
        "RTP/AVP/TCP;unicast;interleaved=2-3;mode=play",
        tcp_writer.buffered(),
    );
    _ = &udp;
}

test "transport negotiation rejects unsafe or inconsistent offers" {
    try std.testing.expectError(error.UnsupportedTransport, Offer.parse("HTTP/UDP;unicast"));
    try std.testing.expectError(
        error.DuplicateParameter,
        Offer.parse("RTP/AVP/UDP;unicast;unicast;client_port=1-2"),
    );
    try std.testing.expectError(
        error.InvalidPortPair,
        Offer.parse("RTP/AVP/UDP;client_port=40000"),
    );
    try std.testing.expectError(
        error.InvalidChannelPair,
        Offer.parse("RTP/AVP/TCP;interleaved=1-2"),
    );

    const udp = try Offer.parse("RTP/AVP/UDP;unicast;client_port=40000-40001");
    try std.testing.expectError(error.ProtocolDenied, negotiate(udp, .{ .allow_udp = false }));

    const tcp = try Offer.parse("RTP/AVP/TCP;unicast;interleaved=0-1");
    try std.testing.expectError(error.ProtocolDenied, negotiate(tcp, .{ .allow_tcp = false }));
}
