const std = @import("std");
const types = @import("types.zig");

pub const SdpError = types.SdpError;
pub const MediaKind = types.MediaKind;
pub const RtpMap = types.RtpMap;

pub const MediaDescription = struct {
    kind: MediaKind,
    port: u16,
    payload_type: u8,
    control: []const u8,
    rtp_map: RtpMap,
};

pub const ParsedSession = struct {
    origin_session_id: []const u8,
    origin_address: []const u8,
    session_name: []const u8,
    media: []MediaDescription,

    pub fn deinit(
        self: *ParsedSession,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.media);
        self.* = undefined;
    }

    pub fn findMedia(
        self: *const ParsedSession,
        kind: MediaKind,
    ) ?*const MediaDescription {
        for (self.media) |*media| {
            if (media.kind == kind) return media;
        }
        return null;
    }
};

pub const BuildOptions = struct {
    origin_session_id: []const u8,
    origin_address: []const u8,
    session_name: []const u8,
    media: []const MediaDescription,
    direction: []const u8 = "recvonly",
};

/// Builds the constrained RTSP v0 SDP subset accepted by Rivulet.
pub fn build(
    allocator: std.mem.Allocator,
    options: BuildOptions,
) (SdpError || error{WriteFailed})![]u8 {
    if (options.media.len > types.max_media) return error.TooManyMedia;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeAll("v=0\r\n");
    try writer.print("o=- {s} 1 IN IP4 {s}\r\n", .{
        options.origin_session_id,
        options.origin_address,
    });
    try writer.print("s={s}\r\n", .{options.session_name});
    try writer.writeAll("t=0 0\r\n");
    for (options.media) |media| {
        try writer.print(
            "m={s} {d} RTP/AVP {d}\r\nc=IN IP4 0.0.0.0\r\n",
            .{ media.kind.label(), media.port, media.payload_type },
        );
        try writer.print("a=control:{s}\r\n", .{media.control});
        try writer.print("a=rtpmap:{d} {s}/{d}", .{
            media.rtp_map.payload_type,
            media.rtp_map.codec,
            media.rtp_map.clock_rate,
        });
        if (media.rtp_map.encoding_parameters) |parameters| {
            try writer.print("/{s}", .{parameters});
        }
        try writer.writeAll("\r\n");
        try writer.print("a={s}\r\n", .{options.direction});
    }
    return output.toOwnedSlice();
}

/// Parses the constrained RTSP v0 SDP subset. All returned strings and media
/// entries borrow `text` except the `media` slice owned by `ParsedSession`.
pub fn parse(
    allocator: std.mem.Allocator,
    text: []const u8,
) SdpError!ParsedSession {
    var saw_version = false;
    var saw_origin = false;
    var saw_session = false;
    var saw_timing = false;
    var origin_session_id: []const u8 = &.{};
    var origin_address: []const u8 = &.{};
    var session_name: []const u8 = &.{};
    var media: std.ArrayListUnmanaged(MediaDescription) = .empty;
    errdefer media.deinit(allocator);
    var current: ?MediaDescription = null;

    var lines = std.mem.splitSequence(u8, text, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line.len < 2 or line[1] != '=') return error.ProtocolViolation;
        const key = line[0];
        const value = line[2..];
        switch (key) {
            'v' => {
                if (saw_version or !std.mem.eql(u8, value, "0")) {
                    return error.ProtocolViolation;
                }
                saw_version = true;
            },
            'o' => {
                if (saw_origin) return error.ProtocolViolation;
                var fields = std.mem.splitScalar(u8, value, ' ');
                _ = fields.next() orelse return error.ProtocolViolation;
                origin_session_id = fields.next() orelse
                    return error.ProtocolViolation;
                _ = fields.next() orelse return error.ProtocolViolation;
                const network = fields.next() orelse
                    return error.ProtocolViolation;
                const address_kind = fields.next() orelse
                    return error.ProtocolViolation;
                origin_address = fields.next() orelse
                    return error.ProtocolViolation;
                if (!std.mem.eql(u8, network, "IN") or
                    !std.mem.eql(u8, address_kind, "IP4"))
                {
                    return error.UnsupportedAddressFamily;
                }
                saw_origin = true;
            },
            's' => {
                if (saw_session) return error.ProtocolViolation;
                if (value.len == 0) return error.ProtocolViolation;
                session_name = value;
                saw_session = true;
            },
            't' => {
                if (saw_timing) return error.ProtocolViolation;
                if (!std.mem.eql(u8, value, "0 0")) {
                    return error.ProtocolViolation;
                }
                saw_timing = true;
            },
            'm' => {
                if (current) |previous| {
                    try media.append(allocator, previous);
                }
                var fields = std.mem.splitScalar(u8, value, ' ');
                const kind_text = fields.next() orelse
                    return error.ProtocolViolation;
                const port_text = fields.next() orelse
                    return error.ProtocolViolation;
                const protocol = fields.next() orelse
                    return error.ProtocolViolation;
                const payload_text = fields.next() orelse
                    return error.ProtocolViolation;
                if (fields.next() != null) return error.ProtocolViolation;
                const kind = MediaKind.parse(kind_text) orelse
                    return error.ProtocolViolation;
                const port = std.fmt.parseInt(u16, port_text, 10) catch
                    return error.ProtocolViolation;
                if (!std.mem.eql(u8, protocol, "RTP/AVP")) {
                    return error.ProtocolViolation;
                }
                const payload_type = std.fmt.parseInt(
                    u8,
                    payload_text,
                    10,
                ) catch return error.ProtocolViolation;
                current = .{
                    .kind = kind,
                    .port = port,
                    .payload_type = payload_type,
                    .control = "",
                    .rtp_map = .{
                        .payload_type = payload_type,
                        .codec = "",
                        .clock_rate = 0,
                    },
                };
            },
            'a' => {
                var active = &(current orelse
                    return error.ProtocolViolation);
                if (types.attributeValue(value, "control:")) |control| {
                    active.control = control;
                } else if (types.attributeValue(value, "rtpmap:")) |map| {
                    active.rtp_map = try types.parseRtpMap(map);
                }
            },
            else => {},
        }
    }

    if (!saw_version or !saw_origin or !saw_session or !saw_timing) {
        return error.ProtocolViolation;
    }
    if (current) |last| try media.append(allocator, last);
    if (media.items.len == 0) return error.ProtocolViolation;
    const owned_media = try media.toOwnedSlice(allocator);
    errdefer allocator.free(owned_media);
    if (owned_media.len == 0) return error.ProtocolViolation;
    for (owned_media) |description| {
        if (description.control.len == 0 or
            description.rtp_map.codec.len == 0 or
            description.rtp_map.clock_rate == 0)
        {
            return error.ProtocolViolation;
        }
    }

    return .{
        .origin_session_id = origin_session_id,
        .origin_address = origin_address,
        .session_name = session_name,
        .media = owned_media,
    };
}
