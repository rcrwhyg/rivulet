const std = @import("std");
const types = @import("types.zig");

const SdpError = types.SdpError;
const max_tracks = types.max_tracks;
const max_media = types.max_media;
const max_header_extensions = types.max_header_extensions;
const max_rtp_codecs = types.max_rtp_codecs;
const max_ice_ufrag = types.max_ice_ufrag;
const max_ice_password = types.max_ice_password;
const fingerprint_text_length = types.fingerprint_text_length;

const Codec = struct {
    payload_type: u8,
    codec: []const u8,
    clock_rate: u32,
    channels: ?u16,
    fmtp: ?[]const u8 = null,
};

const PendingTrack = struct {
    mid: ?[]const u8 = null,
    kind: types.MediaKind,
    first_format: []const u8,
    payload_types: [max_rtp_codecs]u8 = @splat(0),
    payload_type_count: usize = 0,
    codecs: [max_rtp_codecs]Codec = undefined,
    codec_count: usize = 0,
    direction: types.Direction = .sendrecv,
    extensions: [max_header_extensions]types.RtpHeaderExtension = undefined,
    extension_count: usize = 0,
    connection: bool = false,
    mux: bool = false,
};

const PendingApplication = struct {
    mid: ?[]const u8 = null,
    sctp_port: ?u16 = null,
    max_message_size: ?u32 = null,
    connection: bool = false,
};

const PendingSection = union(enum) {
    media: PendingTrack,
    application: PendingApplication,
};

/// Parses a constrained WebRTC SDP offer for WHIP/WHEP media and SCTP
/// DataChannel sessions. Parsed strings borrow `input`; track slices and
/// extension lists are owned by the returned `ParsedSdp`.
pub fn parseOffer(
    input: []const u8,
    allocator: std.mem.Allocator,
) SdpError!types.ParsedSdp {
    return parseOfferWithPreference(input, allocator, .{});
}

pub fn parseOfferWithPreference(
    input: []const u8,
    allocator: std.mem.Allocator,
    preference: types.CodecPreference,
) SdpError!types.ParsedSdp {
    return parseOfferWithOptions(input, allocator, .{
        .codec_preference = preference,
    });
}

pub fn parseOfferWithOptions(
    input: []const u8,
    allocator: std.mem.Allocator,
    options: types.OfferOptions,
) SdpError!types.ParsedSdp {
    if (options.maximum_media_tracks == 0 or
        options.maximum_media_tracks > max_tracks)
    {
        return error.TooManyTracks;
    }
    var saw_version = false;
    var saw_origin = false;
    var saw_session_name = false;
    var saw_timing = false;
    var trickle_ice = false;
    var session_ice_ufrag: ?[]const u8 = null;
    var session_ice_password: ?[]const u8 = null;
    var session_setup: ?types.SetupRole = null;
    var session_fingerprint: ?types.Fingerprint = null;

    var tracks: std.ArrayListUnmanaged(types.Track) = .empty;
    errdefer {
        for (tracks.items) |track| allocator.free(track.extensions);
        tracks.deinit(allocator);
    }
    var rejected_media: std.ArrayListUnmanaged(types.RejectedMedia) = .empty;
    errdefer rejected_media.deinit(allocator);
    var sections: std.ArrayListUnmanaged(types.SectionRef) = .empty;
    errdefer sections.deinit(allocator);
    var data_channel: ?types.DataChannelSection = null;
    var pending: ?PendingSection = null;

    var lines = std.mem.splitSequence(u8, input, "\r\n");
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
                try validateOrigin(value);
                saw_origin = true;
            },
            's' => {
                if (saw_session_name or value.len == 0) {
                    return error.ProtocolViolation;
                }
                saw_session_name = true;
            },
            't' => {
                if (saw_timing or !std.mem.eql(u8, value, "0 0")) {
                    return error.ProtocolViolation;
                }
                saw_timing = true;
            },
            'c' => {
                if (pending) |*section| {
                    switch (section.*) {
                        .media => |*track| track.connection = true,
                        .application => |*application| {
                            application.connection = true;
                        },
                    }
                } else if (!std.mem.eql(u8, value, "IN IP4 0.0.0.0")) {
                    return error.ProtocolViolation;
                }
            },
            'm' => {
                if (pending != null) {
                    try finishSection(
                        allocator,
                        &tracks,
                        &rejected_media,
                        &sections,
                        &data_channel,
                        &pending,
                        options,
                    );
                }
                pending = try beginSection(value);
            },
            'a' => try handleAttribute(
                &pending,
                value,
                &trickle_ice,
                &session_ice_ufrag,
                &session_ice_password,
                &session_setup,
                &session_fingerprint,
            ),
            else => {},
        }
    }

    if (pending != null) {
        try finishSection(
            allocator,
            &tracks,
            &rejected_media,
            &sections,
            &data_channel,
            &pending,
            options,
        );
    }
    if (!saw_version or !saw_origin or !saw_session_name or !saw_timing or
        session_ice_ufrag == null or session_ice_password == null or
        session_setup == null or session_fingerprint == null)
    {
        return error.ProtocolViolation;
    }
    if (tracks.items.len == 0 and data_channel == null) {
        return if (rejected_media.items.len != 0)
            error.UnsupportedCodec
        else
            error.ProtocolViolation;
    }

    const owned_tracks = try tracks.toOwnedSlice(allocator);
    errdefer {
        for (owned_tracks) |track| allocator.free(track.extensions);
        allocator.free(owned_tracks);
    }
    const owned_rejected = try rejected_media.toOwnedSlice(allocator);
    errdefer if (owned_rejected.len != 0) allocator.free(owned_rejected);
    const owned_sections = try sections.toOwnedSlice(allocator);
    errdefer if (owned_sections.len != 0) allocator.free(owned_sections);

    return .{
        .ice_ufrag = session_ice_ufrag.?,
        .ice_password = session_ice_password.?,
        .setup = session_setup.?,
        .fingerprint = session_fingerprint.?,
        .tracks = owned_tracks,
        .data_channel = data_channel,
        .rejected_media = owned_rejected,
        .sections = owned_sections,
        .trickle_ice = trickle_ice,
    };
}

/// Builds a constrained WHIP/WHEP answer for a parsed remote offer.
pub fn buildAnswer(
    allocator: std.mem.Allocator,
    remote: *const types.ParsedSdp,
    options: types.AnswerOptions,
) (SdpError || error{WriteFailed})![]u8 {
    try validateIceCredential(options.local_ice_ufrag, max_ice_ufrag);
    try validateIceCredential(options.local_ice_password, max_ice_password);
    if (options.session_id.len == 0 or options.session_id.len > 64) {
        return error.ProtocolViolation;
    }
    for (options.session_id) |byte| {
        if (byte < '0' or byte > '9') return error.ProtocolViolation;
    }
    if (remote.tracks.len > max_tracks) return error.TooManyTracks;
    if (remote.rejected_media.len > max_media or
        remote.sections.len > max_media)
    {
        return error.TooManyMedia;
    }
    if (remote.data_channel != null and options.sctp_port == 0) {
        return error.ProtocolViolation;
    }

    var output: std.ArrayListUnmanaged(u8) = .empty;
    errdefer output.deinit(allocator);
    try append(&output, allocator, "v=0\r\no=- ");
    try append(&output, allocator, options.session_id);
    try append(&output, allocator, " 1 IN IP4 127.0.0.1\r\ns=");
    try append(&output, allocator, options.session_name);
    try append(&output, allocator, "\r\nt=0 0\r\na=group:BUNDLE");
    try appendBundleMids(&output, allocator, remote);
    try append(
        &output,
        allocator,
        "\r\na=msid-semantic: WMS rivulet\r\na=ice-lite\r\n",
    );
    if (remote.trickle_ice) {
        try append(&output, allocator, "a=ice-options:trickle\r\n");
    }
    const fingerprint_text = try options.local_fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);

    var candidates_written = false;
    if (remote.sections.len != 0) {
        for (remote.sections) |section| {
            switch (section) {
                .track => |index| {
                    if (index >= remote.tracks.len) {
                        return error.ProtocolViolation;
                    }
                    try appendAcceptedTrack(
                        &output,
                        allocator,
                        &remote.tracks[index],
                        fingerprint_text,
                        options,
                        !candidates_written,
                    );
                    candidates_written = true;
                },
                .rejected => |index| {
                    if (index >= remote.rejected_media.len) {
                        return error.ProtocolViolation;
                    }
                    try appendRejectedMedia(
                        &output,
                        allocator,
                        remote.rejected_media[index],
                    );
                },
                .data_channel => {
                    const data_channel = remote.data_channel orelse
                        return error.ProtocolViolation;
                    try appendDataChannelSection(
                        &output,
                        allocator,
                        data_channel,
                        fingerprint_text,
                        options,
                        !candidates_written,
                    );
                    candidates_written = true;
                },
            }
        }
    } else {
        for (remote.tracks) |*track| {
            try appendAcceptedTrack(
                &output,
                allocator,
                track,
                fingerprint_text,
                options,
                !candidates_written,
            );
            candidates_written = true;
        }
        if (remote.data_channel) |data_channel| {
            try appendDataChannelSection(
                &output,
                allocator,
                data_channel,
                fingerprint_text,
                options,
                !candidates_written,
            );
            candidates_written = true;
        }
    }
    return output.toOwnedSlice(allocator);
}

fn appendBundleMids(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    remote: *const types.ParsedSdp,
) SdpError!void {
    if (remote.sections.len == 0) {
        for (remote.tracks) |track| {
            try append(output, allocator, " ");
            try append(output, allocator, track.mid);
        }
        if (remote.data_channel) |data_channel| {
            try append(output, allocator, " ");
            try append(output, allocator, data_channel.mid);
        }
        return;
    }
    for (remote.sections) |section| {
        switch (section) {
            .track => |index| {
                if (index >= remote.tracks.len) return error.ProtocolViolation;
                try append(output, allocator, " ");
                try append(output, allocator, remote.tracks[index].mid);
            },
            .rejected => |index| {
                if (index >= remote.rejected_media.len) {
                    return error.ProtocolViolation;
                }
            },
            .data_channel => {
                const data_channel = remote.data_channel orelse
                    return error.ProtocolViolation;
                try append(output, allocator, " ");
                try append(output, allocator, data_channel.mid);
            },
        }
    }
}

fn appendAcceptedTrack(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    track: *const types.Track,
    fingerprint_text: []const u8,
    options: types.AnswerOptions,
    include_candidates: bool,
) (SdpError || error{WriteFailed})!void {
    var payload_buffer: [8]u8 = undefined;
    const payload_text = std.fmt.bufPrint(
        &payload_buffer,
        "{d}",
        .{track.payload_type},
    ) catch return error.ProtocolViolation;
    try append(output, allocator, "m=");
    try append(output, allocator, track.kind.label());
    try append(output, allocator, " 9 UDP/TLS/RTP/SAVPF ");
    try append(output, allocator, payload_text);
    try append(output, allocator, "\r\nc=IN IP4 0.0.0.0\r\n");
    try appendSecurityAttributes(
        output,
        allocator,
        fingerprint_text,
        options,
    );
    try appendAttribute(output, allocator, "mid", track.mid);
    try append(output, allocator, "a=");
    const direction = answerDirection(track.direction, options.role);
    try append(output, allocator, direction.label());
    try append(output, allocator, "\r\n");
    var rtp_buffer: [160]u8 = undefined;
    const rtp_text = if (track.channels) |channels|
        std.fmt.bufPrint(&rtp_buffer, "{d} {s}/{d}/{d}", .{
            track.payload_type,
            track.codec,
            track.clock_rate,
            channels,
        }) catch return error.ProtocolViolation
    else
        std.fmt.bufPrint(&rtp_buffer, "{d} {s}/{d}", .{
            track.payload_type,
            track.codec,
            track.clock_rate,
        }) catch return error.ProtocolViolation;
    try appendAttribute(output, allocator, "rtpmap", rtp_text);
    if (track.fmtp) |fmtp| {
        try append(output, allocator, "a=fmtp:");
        try append(output, allocator, payload_text);
        try append(output, allocator, " ");
        try append(output, allocator, fmtp);
        try append(output, allocator, "\r\n");
    }
    try append(output, allocator, "a=rtcp-mux\r\n");
    for (track.extensions) |extension| {
        var extension_buffer: [192]u8 = undefined;
        const text = if (extension.direction) |extension_direction|
            std.fmt.bufPrint(
                &extension_buffer,
                "{d}/{s} {s}",
                .{ extension.id, extension_direction.label(), extension.uri },
            ) catch return error.ProtocolViolation
        else
            std.fmt.bufPrint(
                &extension_buffer,
                "{d} {s}",
                .{ extension.id, extension.uri },
            ) catch return error.ProtocolViolation;
        try appendAttribute(output, allocator, "extmap", text);
    }
    if (include_candidates) {
        try appendCandidates(output, allocator, options.candidates);
    }
}

fn appendRejectedMedia(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    rejected: types.RejectedMedia,
) SdpError!void {
    if (rejected.kind == .application or rejected.first_format.len == 0 or
        rejected.mid.len == 0)
    {
        return error.ProtocolViolation;
    }
    try append(output, allocator, "m=");
    try append(output, allocator, rejected.kind.label());
    try append(output, allocator, " 0 UDP/TLS/RTP/SAVPF ");
    try append(output, allocator, rejected.first_format);
    try append(output, allocator, "\r\nc=IN IP4 0.0.0.0\r\n");
    try appendAttribute(output, allocator, "mid", rejected.mid);
    try append(output, allocator, "a=inactive\r\n");
}

fn appendDataChannelSection(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    data_channel: types.DataChannelSection,
    fingerprint_text: []const u8,
    options: types.AnswerOptions,
    include_candidates: bool,
) (SdpError || error{WriteFailed})!void {
    try append(
        output,
        allocator,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 0.0.0.0\r\n",
    );
    try appendSecurityAttributes(
        output,
        allocator,
        fingerprint_text,
        options,
    );
    try appendAttribute(output, allocator, "mid", data_channel.mid);
    var port_buffer: [5]u8 = undefined;
    const port_text = std.fmt.bufPrint(&port_buffer, "{d}", .{
        options.sctp_port,
    }) catch return error.ProtocolViolation;
    try appendAttribute(output, allocator, "sctp-port", port_text);
    if (options.max_message_size orelse data_channel.max_message_size) |size| {
        var size_buffer: [10]u8 = undefined;
        const size_text = std.fmt.bufPrint(&size_buffer, "{d}", .{size}) catch
            return error.ProtocolViolation;
        try appendAttribute(output, allocator, "max-message-size", size_text);
    }
    if (include_candidates) {
        try appendCandidates(output, allocator, options.candidates);
    }
}

fn appendSecurityAttributes(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    fingerprint_text: []const u8,
    options: types.AnswerOptions,
) SdpError!void {
    try appendAttribute(output, allocator, "ice-ufrag", options.local_ice_ufrag);
    try appendAttribute(output, allocator, "ice-pwd", options.local_ice_password);
    var fingerprint_buffer: [128]u8 = undefined;
    const fingerprint = std.fmt.bufPrint(
        &fingerprint_buffer,
        "sha-256 {s}",
        .{fingerprint_text},
    ) catch return error.ProtocolViolation;
    try appendAttribute(output, allocator, "fingerprint", fingerprint);
    try appendAttribute(output, allocator, "setup", options.local_setup.label());
}

fn appendCandidates(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    candidates: []const types.Candidate,
) (SdpError || error{WriteFailed})!void {
    for (candidates, 0..) |candidate, index| {
        const wire = try renderCandidate(allocator, candidate);
        defer allocator.free(wire);
        try append(output, allocator, wire);
        if (index + 1 == candidates.len) {
            try append(output, allocator, "a=end-of-candidates\r\n");
        }
    }
}

fn answerDirection(
    remote_direction: types.Direction,
    role: types.SessionRole,
) types.Direction {
    return switch (role) {
        .publish => if (remote_direction == .inactive) .inactive else .recvonly,
        .play => if (remote_direction == .inactive) .inactive else .sendonly,
    };
}

fn validateOrigin(value: []const u8) SdpError!void {
    if (!std.mem.startsWith(u8, value, "- ")) return error.ProtocolViolation;
    var fields = std.mem.tokenizeScalar(u8, value["- ".len..], ' ');
    _ = fields.next() orelse return error.ProtocolViolation;
    _ = fields.next() orelse return error.ProtocolViolation;
    const network = fields.next() orelse return error.ProtocolViolation;
    const address_type = fields.next() orelse return error.ProtocolViolation;
    const address = fields.next() orelse return error.ProtocolViolation;
    if (!std.mem.eql(u8, network, "IN") or
        address_type.len == 0 or
        address.len == 0)
    {
        return error.ProtocolViolation;
    }
}

fn beginSection(value: []const u8) SdpError!PendingSection {
    var fields = std.mem.tokenizeScalar(u8, value, ' ');
    const kind_text = fields.next() orelse return error.ProtocolViolation;
    const port_text = fields.next() orelse return error.ProtocolViolation;
    const protocol = fields.next() orelse return error.UnsupportedProtocol;
    if (!std.mem.eql(u8, port_text, "9")) return error.ProtocolViolation;
    if (std.mem.eql(u8, kind_text, "application")) {
        if (!std.mem.eql(u8, protocol, "UDP/DTLS/SCTP")) {
            return error.UnsupportedProtocol;
        }
        const format = fields.next() orelse return error.ProtocolViolation;
        if (!std.mem.eql(u8, format, "webrtc-datachannel")) {
            return error.UnsupportedProtocol;
        }
        if (fields.next() != null) return error.ProtocolViolation;
        return .{ .application = .{} };
    }
    if (!std.mem.eql(u8, protocol, "UDP/TLS/RTP/SAVPF")) {
        return error.UnsupportedProtocol;
    }
    const kind = types.MediaKind.parse(kind_text) orelse
        return error.ProtocolViolation;
    if (kind == .application) return error.ProtocolViolation;
    var track: PendingTrack = .{ .kind = kind, .first_format = "" };
    while (fields.next()) |payload_text| {
        if (track.payload_type_count == 0) {
            track.first_format = payload_text;
        }
        if (track.payload_type_count >= max_rtp_codecs) {
            return error.TooManyTracks;
        }
        const payload_type = std.fmt.parseInt(u8, payload_text, 10) catch
            return error.ProtocolViolation;
        if (payload_type > 127) return error.ProtocolViolation;
        for (track.payload_types[0..track.payload_type_count]) |existing| {
            if (existing == payload_type) return error.ProtocolViolation;
        }
        track.payload_types[track.payload_type_count] = payload_type;
        track.payload_type_count += 1;
    }
    if (track.payload_type_count == 0) return error.ProtocolViolation;
    return .{ .media = track };
}

fn finishSection(
    allocator: std.mem.Allocator,
    tracks: *std.ArrayListUnmanaged(types.Track),
    rejected_media: *std.ArrayListUnmanaged(types.RejectedMedia),
    sections: *std.ArrayListUnmanaged(types.SectionRef),
    data_channel: *?types.DataChannelSection,
    pending: *?PendingSection,
    options: types.OfferOptions,
) SdpError!void {
    const section = pending.* orelse return;
    switch (section) {
        .media => |track| {
            const mid = track.mid orelse return error.InvalidMid;
            if (midExists(tracks.items, rejected_media.items, data_channel.*, mid)) {
                return error.DuplicateMid;
            }
            const maybe_codec = selectCodec(&track, options.codec_preference);
            if (maybe_codec == null) {
                if (!options.allow_partial_media) return error.UnsupportedCodec;
                try recordRejectedMedia(
                    allocator,
                    rejected_media,
                    sections,
                    track,
                );
                pending.* = null;
                return;
            }
            const at_track_limit = tracks.items.len >= options.maximum_media_tracks or
                tracks.items.len >= max_tracks;
            if (at_track_limit) {
                if (!options.allow_partial_media) return error.TooManyTracks;
                try recordRejectedMedia(
                    allocator,
                    rejected_media,
                    sections,
                    track,
                );
                pending.* = null;
                return;
            }
            const codec = maybe_codec.?;
            if (!track.connection or !track.mux) {
                return error.ProtocolViolation;
            }
            const extensions = try allocator.alloc(
                types.RtpHeaderExtension,
                track.extension_count,
            );
            errdefer allocator.free(extensions);
            @memcpy(extensions, track.extensions[0..track.extension_count]);
            const track_index = tracks.items.len;
            try tracks.append(allocator, .{
                .mid = mid,
                .kind = track.kind,
                .direction = track.direction,
                .payload_type = codec.payload_type,
                .codec = codec.codec,
                .clock_rate = codec.clock_rate,
                .channels = codec.channels,
                .fmtp = codec.fmtp,
                .extensions = extensions,
            });
            try sections.append(allocator, .{ .track = track_index });
        },
        .application => |application| {
            const mid = application.mid orelse return error.InvalidMid;
            if (!application.connection) return error.ProtocolViolation;
            const sctp_port = application.sctp_port orelse
                return error.ProtocolViolation;
            if (sctp_port == 0 or data_channel.* != null) {
                return error.ProtocolViolation;
            }
            if (midExists(tracks.items, rejected_media.items, data_channel.*, mid)) {
                return error.DuplicateMid;
            }
            data_channel.* = .{
                .mid = mid,
                .sctp_port = sctp_port,
                .max_message_size = application.max_message_size,
            };
            try sections.append(allocator, .data_channel);
        },
    }
    pending.* = null;
}

fn recordRejectedMedia(
    allocator: std.mem.Allocator,
    rejected_media: *std.ArrayListUnmanaged(types.RejectedMedia),
    sections: *std.ArrayListUnmanaged(types.SectionRef),
    track: PendingTrack,
) SdpError!void {
    if (rejected_media.items.len >= max_media) return error.TooManyMedia;
    try rejected_media.append(allocator, .{
        .mid = track.mid.?,
        .kind = track.kind,
        .first_format = track.first_format,
    });
    try sections.append(allocator, .{
        .rejected = rejected_media.items.len - 1,
    });
}

fn midExists(
    tracks: []const types.Track,
    rejected_media: []const types.RejectedMedia,
    data_channel: ?types.DataChannelSection,
    mid: []const u8,
) bool {
    for (tracks) |existing| {
        if (std.mem.eql(u8, existing.mid, mid)) return true;
    }
    for (rejected_media) |existing| {
        if (std.mem.eql(u8, existing.mid, mid)) return true;
    }
    if (data_channel) |existing| {
        if (std.mem.eql(u8, existing.mid, mid)) return true;
    }
    return false;
}

fn selectCodec(
    track: *const PendingTrack,
    preference: types.CodecPreference,
) ?Codec {
    if (preference.kind) |kind| {
        if (track.kind != kind) return null;
    }
    if (track.codec_count == 0) return null;
    if (preference.payload_type == null and preference.codec == null) {
        return track.codecs[0];
    }
    for (track.codecs[0..track.codec_count]) |codec| {
        if (preference.payload_type) |payload_type| {
            if (codec.payload_type != payload_type) continue;
        }
        if (preference.codec) |name| {
            if (!std.ascii.eqlIgnoreCase(codec.codec, name)) continue;
        }
        return codec;
    }
    return null;
}

fn handleAttribute(
    pending: *?PendingSection,
    value: []const u8,
    trickle_ice: *bool,
    session_ice_ufrag: *?[]const u8,
    session_ice_password: *?[]const u8,
    session_setup: *?types.SetupRole,
    session_fingerprint: *?types.Fingerprint,
) SdpError!void {
    if (types.attributeValue(value, "ice-options:")) |parsed| {
        try parseIceOptions(parsed, trickle_ice);
        return;
    }
    if (types.attributeValue(value, "ice-ufrag:")) |parsed| {
        try validateIceCredential(parsed, max_ice_ufrag);
        try mergeStringAttribute(session_ice_ufrag, parsed);
        return;
    }
    if (types.attributeValue(value, "ice-pwd:")) |parsed| {
        try validateIceCredential(parsed, max_ice_password);
        try mergeStringAttribute(session_ice_password, parsed);
        return;
    }
    if (types.attributeValue(value, "fingerprint:")) |parsed| {
        const fingerprint = try parseFingerprint(parsed);
        if (session_fingerprint.*) |existing| {
            if (!existing.eql(fingerprint)) return error.ProtocolViolation;
        } else {
            session_fingerprint.* = fingerprint;
        }
        return;
    }
    if (types.attributeValue(value, "setup:")) |parsed| {
        const setup = types.SetupRole.parse(parsed) orelse
            return error.ProtocolViolation;
        if (session_setup.*) |existing| {
            if (existing != setup) return error.ProtocolViolation;
        } else {
            session_setup.* = setup;
        }
        return;
    }
    if (pending.* == null) return;

    if (types.attributeValue(value, "mid:")) |parsed| {
        const mid = try parseMid(parsed);
        const section = if (pending.*) |*value_ptr| value_ptr else return;
        switch (section.*) {
            .media => |*track| {
                if (track.mid != null) return error.InvalidMid;
                track.mid = mid;
            },
            .application => |*application| {
                if (application.mid != null) return error.InvalidMid;
                application.mid = mid;
            },
        }
        return;
    }
    if (types.attributeValue(value, "candidate:")) |parsed| {
        try parseCandidate(parsed);
        return;
    }
    const section = if (pending.*) |*value_ptr| value_ptr else return;
    switch (section.*) {
        .media => |*track| try handleMediaAttribute(track, value),
        .application => |*application| {
            try handleApplicationAttribute(application, value);
        },
    }
}

fn parseMid(parsed: []const u8) SdpError![]const u8 {
    if (parsed.len == 0 or parsed.len > 32) return error.InvalidMid;
    for (parsed) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-' or byte == '_';
        if (!allowed) return error.InvalidMid;
    }
    return parsed;
}

fn parseIceOptions(value: []const u8, trickle_ice: *bool) SdpError!void {
    if (value.len == 0 or value.len > 128) return error.ProtocolViolation;
    var tokens = std.mem.tokenizeScalar(u8, value, ' ');
    var count: usize = 0;
    while (tokens.next()) |token| {
        count += 1;
        if (count > 16 or token.len == 0 or token.len > 32) {
            return error.ProtocolViolation;
        }
        if (!isVisibleToken(token)) return error.ProtocolViolation;
        if (std.mem.eql(u8, token, "trickle")) trickle_ice.* = true;
    }
    if (count == 0) return error.ProtocolViolation;
}

fn handleMediaAttribute(track: *PendingTrack, value: []const u8) SdpError!void {
    if (types.attributeValue(value, "rtpmap:")) |parsed| {
        const rtp_map = try parseRtpMap(parsed);
        var offered = false;
        for (track.payload_types[0..track.payload_type_count]) |payload_type| {
            if (payload_type == rtp_map.payload_type) {
                offered = true;
                break;
            }
        }
        if (!offered) return error.ProtocolViolation;
        for (track.codecs[0..track.codec_count]) |existing| {
            if (existing.payload_type == rtp_map.payload_type) {
                return error.ProtocolViolation;
            }
        }
        if (track.codec_count >= max_rtp_codecs) return error.TooManyTracks;
        track.codecs[track.codec_count] = rtp_map;
        track.codec_count += 1;
        return;
    }
    if (types.attributeValue(value, "fmtp:")) |parsed| {
        const space = std.mem.indexOfScalar(u8, parsed, ' ') orelse
            return error.ProtocolViolation;
        const payload_type = std.fmt.parseInt(
            u8,
            parsed[0..space],
            10,
        ) catch return error.ProtocolViolation;
        const parameters = parsed[space + 1 ..];
        if (parameters.len == 0 or parameters.len > 256) {
            return error.ProtocolViolation;
        }
        var offered = false;
        for (track.payload_types[0..track.payload_type_count]) |candidate| {
            if (candidate == payload_type) {
                offered = true;
                break;
            }
        }
        if (!offered) return error.ProtocolViolation;
        for (track.codecs[0..track.codec_count]) |*codec| {
            if (codec.payload_type == payload_type) {
                codec.fmtp = parameters;
                break;
            }
        }
        return;
    }
    if (types.attributeValue(value, "extmap:")) |parsed| {
        const extension = try parseExtmap(parsed);
        if (track.extension_count >= max_header_extensions) {
            return error.InvalidExtension;
        }
        for (track.extensions[0..track.extension_count]) |existing| {
            if (existing.id == extension.id) return error.InvalidExtension;
        }
        track.extensions[track.extension_count] = extension;
        track.extension_count += 1;
        return;
    }
    if (std.mem.eql(u8, value, "rtcp-mux") or
        std.mem.eql(u8, value, "rtcp-mux-only"))
    {
        track.mux = true;
        return;
    }
    if (types.Direction.parse(value)) |direction| {
        track.direction = direction;
    }
}

fn handleApplicationAttribute(
    application: *PendingApplication,
    value: []const u8,
) SdpError!void {
    if (types.attributeValue(value, "sctp-port:")) |parsed| {
        if (application.sctp_port != null) return error.ProtocolViolation;
        const port = std.fmt.parseInt(u16, parsed, 10) catch
            return error.ProtocolViolation;
        if (port == 0) return error.ProtocolViolation;
        application.sctp_port = port;
        return;
    }
    if (types.attributeValue(value, "max-message-size:")) |parsed| {
        if (application.max_message_size != null) {
            return error.ProtocolViolation;
        }
        application.max_message_size = std.fmt.parseInt(
            u32,
            parsed,
            10,
        ) catch return error.ProtocolViolation;
        return;
    }
    if (types.Direction.parse(value) != null) {
        return;
    }
}

fn mergeStringAttribute(target: *?[]const u8, value: []const u8) SdpError!void {
    if (target.*) |existing| {
        if (!std.mem.eql(u8, existing, value)) {
            return error.ProtocolViolation;
        }
    } else {
        target.* = value;
    }
}

fn parseExtmap(value: []const u8) SdpError!types.RtpHeaderExtension {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidExtension;
    const id_text = value[0..space];
    const rest = value[space + 1 ..];
    const uri_end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const uri = rest[0..uri_end];
    if (uri.len == 0 or uri.len > 128) return error.InvalidExtension;
    for (uri) |byte| {
        if (byte < 0x21 or byte > 0x7e) return error.InvalidExtension;
    }
    const slash = std.mem.indexOfScalar(u8, id_text, '/');
    const id_part = if (slash) |index| id_text[0..index] else id_text;
    const id = std.fmt.parseInt(u8, id_part, 10) catch
        return error.InvalidExtension;
    if (id == 0) return error.InvalidExtension;
    var direction: ?types.Direction = null;
    if (slash) |index| {
        if (index + 1 >= id_text.len) return error.InvalidExtension;
        direction = types.Direction.parse(id_text[index + 1 ..]) orelse
            return error.InvalidExtension;
    }
    return .{ .id = id, .uri = uri, .direction = direction };
}

fn parseRtpMap(value: []const u8) SdpError!Codec {
    const map = try types.parseRtpMap(value);
    if (map.encoding_parameters != null and map.channels == null) {
        return error.InvalidRtpMap;
    }
    return .{
        .payload_type = map.payload_type,
        .codec = map.codec,
        .clock_rate = map.clock_rate,
        .channels = map.channels,
    };
}

fn parseFingerprint(value: []const u8) SdpError!types.Fingerprint {
    var iterator = std.mem.splitScalar(u8, value, ' ');
    const algorithm = iterator.next() orelse
        return error.UnsupportedFingerprint;
    const text = iterator.next() orelse return error.InvalidFingerprint;
    if (iterator.next() != null or
        !std.mem.eql(u8, algorithm, "sha-256") or
        text.len != fingerprint_text_length)
    {
        return error.UnsupportedFingerprint;
    }
    var fingerprint: types.Fingerprint = .{ .bytes = undefined };
    var cursor: usize = 0;
    for (&fingerprint.bytes) |*byte| {
        byte.* = try parseHexPair(text[cursor..][0..2]);
        cursor += 2;
        if (cursor < text.len) {
            if (text[cursor] != ':') return error.InvalidFingerprint;
            cursor += 1;
        }
    }
    return fingerprint;
}

fn parseCandidate(value: []const u8) SdpError!void {
    var fields = std.mem.tokenizeScalar(u8, value, ' ');
    const foundation = fields.next() orelse return error.InvalidCandidate;
    const component = fields.next() orelse return error.InvalidCandidate;
    const transport = fields.next() orelse return error.InvalidCandidate;
    const priority_text = fields.next() orelse return error.InvalidCandidate;
    const address = fields.next() orelse return error.InvalidCandidate;
    const port_text = fields.next() orelse return error.InvalidCandidate;
    if (foundation.len == 0 or foundation.len > 32) {
        return error.InvalidCandidate;
    }
    const component_id = std.fmt.parseInt(u16, component, 10) catch
        return error.InvalidCandidate;
    if (component_id == 0 or component_id > 256) {
        return error.InvalidCandidate;
    }
    if (!std.ascii.eqlIgnoreCase(transport, "udp") and
        !std.ascii.eqlIgnoreCase(transport, "tcp"))
    {
        return error.InvalidCandidate;
    }
    const priority = std.fmt.parseInt(u32, priority_text, 10) catch
        return error.InvalidCandidate;
    const port = std.fmt.parseInt(u16, port_text, 10) catch
        return error.InvalidCandidate;
    if (priority == 0 or port == 0 or address.len == 0 or
        address.len > 255)
    {
        return error.InvalidCandidate;
    }
    const type_keyword = fields.next() orelse return error.InvalidCandidate;
    const type_text = fields.next() orelse return error.InvalidCandidate;
    if (!std.ascii.eqlIgnoreCase(type_keyword, "typ")) {
        return error.InvalidCandidate;
    }
    if (types.CandidateType.parse(type_text) == null) {
        return error.InvalidCandidate;
    }
}

const max_trickle_lines = 512;
const max_trickle_candidate_bytes = 512;
const max_bundle_mids = types.max_tracks;

/// Validates an RFC 8840 SDP fragment used by a WHIP/WHEP trickle-ICE PATCH.
/// Candidate transports that Rivulet does not use are accepted syntactically
/// and ignored by the ICE-lite server. Credential changes identify an ICE
/// restart, which is explicitly outside the current WebRTC baseline.
pub fn validateTrickleIceFragment(
    input: []const u8,
    expected_ice_ufrag: []const u8,
    expected_ice_password: []const u8,
) SdpError!void {
    if (input.len == 0 or input.len > types.max_trickle_fragment_bytes) {
        return error.InvalidTrickleFragment;
    }
    var bundle_mids: [max_bundle_mids][]const u8 = undefined;
    var bundle_count: usize = 0;
    var section_mids: [max_media][]const u8 = undefined;
    var section_count: usize = 0;
    var current_mid: ?[]const u8 = null;
    var fragment_ufrag: ?[]const u8 = null;
    var fragment_password: ?[]const u8 = null;
    var saw_group = false;
    var in_media = false;
    var has_candidate = false;
    var has_end = false;
    var line_count: usize = 0;

    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |raw_line| {
        line_count += 1;
        if (line_count > max_trickle_lines) {
            return error.InvalidTrickleFragment;
        }
        const line = if (raw_line.len != 0 and
            raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        if (line.len == 0) continue;
        if (!isVisibleLine(line) or line.len < 2 or line[1] != '=') {
            return error.InvalidTrickleFragment;
        }
        const key = line[0];
        const value = line[2..];
        if (key == 'm') {
            if (in_media) {
                try recordTrickleMid(
                    current_mid orelse return error.InvalidTrickleFragment,
                    &section_mids,
                    &section_count,
                );
            }
            try validateTrickleMediaLine(value);
            in_media = true;
            current_mid = null;
        } else if (key == 'a') {
            try handleTrickleAttribute(
                value,
                in_media,
                &saw_group,
                &bundle_mids,
                &bundle_count,
                &current_mid,
                &fragment_ufrag,
                &fragment_password,
                &has_candidate,
                &has_end,
                expected_ice_ufrag,
                expected_ice_password,
            );
        } else {
            return error.InvalidTrickleFragment;
        }
    }
    if (in_media) {
        try recordTrickleMid(
            current_mid orelse return error.InvalidTrickleFragment,
            &section_mids,
            &section_count,
        );
    }
    if (section_count == 0 or (!has_candidate and !has_end)) {
        return error.InvalidTrickleFragment;
    }
    if (saw_group and bundle_count == 0) return error.InvalidTrickleFragment;
    if (saw_group) {
        for (section_mids[0..section_count]) |mid| {
            if (!containsMid(bundle_mids[0..bundle_count], mid)) {
                return error.InvalidTrickleFragment;
            }
        }
    }
}

fn handleTrickleAttribute(
    value: []const u8,
    in_media: bool,
    saw_group: *bool,
    bundle_mids: *[max_bundle_mids][]const u8,
    bundle_count: *usize,
    current_mid: *?[]const u8,
    fragment_ufrag: *?[]const u8,
    fragment_password: *?[]const u8,
    has_candidate: *bool,
    has_end: *bool,
    expected_ice_ufrag: []const u8,
    expected_ice_password: []const u8,
) SdpError!void {
    if (types.attributeValue(value, "group:")) |group| {
        if (in_media) return error.InvalidTrickleFragment;
        try parseTrickleBundleGroup(group, saw_group, bundle_mids, bundle_count);
        return;
    }
    if (types.attributeValue(value, "mid:")) |parsed| {
        if (!in_media or current_mid.* != null) {
            return error.InvalidTrickleFragment;
        }
        current_mid.* = parseMid(parsed) catch return error.InvalidTrickleFragment;
        return;
    }
    if (types.attributeValue(value, "ice-ufrag:")) |parsed| {
        validateIceCredential(parsed, max_ice_ufrag) catch
            return error.InvalidTrickleFragment;
        try mergeTrickleCredential(
            fragment_ufrag,
            parsed,
            expected_ice_ufrag,
        );
        return;
    }
    if (types.attributeValue(value, "ice-pwd:")) |parsed| {
        validateIceCredential(parsed, max_ice_password) catch
            return error.InvalidTrickleFragment;
        try mergeTrickleCredential(
            fragment_password,
            parsed,
            expected_ice_password,
        );
        return;
    }
    if (types.attributeValue(value, "ice-options:")) |parsed| {
        var ignored = false;
        parseIceOptions(parsed, &ignored) catch
            return error.InvalidTrickleFragment;
        return;
    }
    if (types.attributeValue(value, "candidate:")) |parsed| {
        if (!in_media) return error.InvalidTrickleFragment;
        validateTrickleCandidate(parsed) catch
            return error.InvalidTrickleFragment;
        has_candidate.* = true;
        return;
    }
    if (std.mem.eql(u8, value, "end-of-candidates")) {
        if (!in_media) return error.InvalidTrickleFragment;
        has_end.* = true;
        return;
    }
    if (!isVisibleLine(value)) return error.InvalidTrickleFragment;
}

fn parseTrickleBundleGroup(
    group: []const u8,
    saw_group: *bool,
    bundle_mids: *[max_bundle_mids][]const u8,
    bundle_count: *usize,
) SdpError!void {
    if (saw_group.* or !std.mem.startsWith(u8, group, "BUNDLE ")) {
        return error.InvalidTrickleFragment;
    }
    saw_group.* = true;
    var tokens = std.mem.tokenizeScalar(u8, group["BUNDLE ".len..], ' ');
    while (tokens.next()) |token| {
        if (bundle_count.* >= max_bundle_mids) {
            return error.InvalidTrickleFragment;
        }
        const mid = parseMid(token) catch return error.InvalidTrickleFragment;
        if (containsMid(bundle_mids[0..bundle_count.*], mid)) {
            return error.InvalidTrickleFragment;
        }
        bundle_mids[bundle_count.*] = mid;
        bundle_count.* += 1;
    }
    if (bundle_count.* == 0) return error.InvalidTrickleFragment;
}

fn mergeTrickleCredential(
    slot: *?[]const u8,
    value: []const u8,
    expected: []const u8,
) SdpError!void {
    if (slot.*) |existing| {
        if (!std.mem.eql(u8, existing, value)) {
            return error.InvalidTrickleFragment;
        }
    } else {
        slot.* = value;
    }
    if (!std.mem.eql(u8, value, expected)) {
        return error.IceRestartUnsupported;
    }
}

fn recordTrickleMid(
    mid: []const u8,
    section_mids: *[max_media][]const u8,
    section_count: *usize,
) SdpError!void {
    if (section_count.* >= max_media) return error.InvalidTrickleFragment;
    if (containsMid(section_mids[0..section_count.*], mid)) {
        return error.InvalidTrickleFragment;
    }
    section_mids[section_count.*] = mid;
    section_count.* += 1;
}

fn containsMid(mids: []const []const u8, target: []const u8) bool {
    for (mids) |mid| {
        if (std.mem.eql(u8, mid, target)) return true;
    }
    return false;
}

fn validateTrickleMediaLine(value: []const u8) SdpError!void {
    var fields = std.mem.tokenizeScalar(u8, value, ' ');
    const kind = fields.next() orelse return error.InvalidTrickleFragment;
    const port = fields.next() orelse return error.InvalidTrickleFragment;
    const protocol = fields.next() orelse return error.InvalidTrickleFragment;
    if (!std.mem.eql(u8, port, "9")) return error.InvalidTrickleFragment;

    if (std.mem.eql(u8, kind, "application")) {
        if (!std.mem.eql(u8, protocol, "UDP/DTLS/SCTP")) {
            return error.InvalidTrickleFragment;
        }
        const format = fields.next() orelse return error.InvalidTrickleFragment;
        if (!std.mem.eql(u8, format, "webrtc-datachannel") or
            fields.next() != null)
        {
            return error.InvalidTrickleFragment;
        }
        return;
    }
    if (!std.mem.eql(u8, kind, "audio") and !std.mem.eql(u8, kind, "video")) {
        return error.InvalidTrickleFragment;
    }
    if (!std.mem.eql(u8, protocol, "UDP/TLS/RTP/SAVPF")) {
        return error.InvalidTrickleFragment;
    }
    var format_count: usize = 0;
    while (fields.next()) |payload_text| {
        format_count += 1;
        if (format_count > max_rtp_codecs) {
            return error.InvalidTrickleFragment;
        }
        const payload_type = std.fmt.parseInt(u8, payload_text, 10) catch
            return error.InvalidTrickleFragment;
        if (payload_type > 127) return error.InvalidTrickleFragment;
    }
    if (format_count == 0) return error.InvalidTrickleFragment;
}

fn validateTrickleCandidate(value: []const u8) SdpError!void {
    if (value.len == 0 or value.len > max_trickle_candidate_bytes) {
        return error.InvalidTrickleFragment;
    }
    var fields = std.mem.tokenizeScalar(u8, value, ' ');
    const foundation = fields.next() orelse return error.InvalidTrickleFragment;
    const component_text = fields.next() orelse return error.InvalidTrickleFragment;
    const transport = fields.next() orelse return error.InvalidTrickleFragment;
    const priority_text = fields.next() orelse return error.InvalidTrickleFragment;
    const address = fields.next() orelse return error.InvalidTrickleFragment;
    const port_text = fields.next() orelse return error.InvalidTrickleFragment;
    if (foundation.len == 0 or foundation.len > 32) {
        return error.InvalidTrickleFragment;
    }
    for (foundation) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or byte == '+' or byte == '/';
        if (!allowed) return error.InvalidTrickleFragment;
    }
    const component = std.fmt.parseInt(u16, component_text, 10) catch
        return error.InvalidTrickleFragment;
    if (component == 0 or component > 256) {
        return error.InvalidTrickleFragment;
    }
    if (!std.ascii.eqlIgnoreCase(transport, "udp") and
        !std.ascii.eqlIgnoreCase(transport, "tcp"))
    {
        return error.InvalidTrickleFragment;
    }
    const priority = std.fmt.parseInt(u32, priority_text, 10) catch
        return error.InvalidTrickleFragment;
    if (priority == 0 or address.len == 0 or address.len > 255 or
        !isVisibleToken(address))
    {
        return error.InvalidTrickleFragment;
    }
    const port = std.fmt.parseInt(u16, port_text, 10) catch
        return error.InvalidTrickleFragment;
    if (port == 0) return error.InvalidTrickleFragment;
    const type_keyword = fields.next() orelse return error.InvalidTrickleFragment;
    const type_text = fields.next() orelse return error.InvalidTrickleFragment;
    if (!std.ascii.eqlIgnoreCase(type_keyword, "typ") or
        !isCandidateType(type_text))
    {
        return error.InvalidTrickleFragment;
    }
    while (fields.next()) |key| {
        const extension_value = fields.next() orelse
            return error.InvalidTrickleFragment;
        if (key.len == 0 or key.len > 32 or extension_value.len == 0 or
            extension_value.len > 255 or !isVisibleToken(key) or
            !isVisibleToken(extension_value))
        {
            return error.InvalidTrickleFragment;
        }
        if (std.ascii.eqlIgnoreCase(key, "tcptype")) {
            if (!std.ascii.eqlIgnoreCase(extension_value, "active") and
                !std.ascii.eqlIgnoreCase(extension_value, "passive") and
                !std.ascii.eqlIgnoreCase(extension_value, "so"))
            {
                return error.InvalidTrickleFragment;
            }
        } else if (std.ascii.eqlIgnoreCase(key, "generation") or
            std.ascii.eqlIgnoreCase(key, "network-id") or
            std.ascii.eqlIgnoreCase(key, "network-cost"))
        {
            _ = std.fmt.parseInt(u32, extension_value, 10) catch
                return error.InvalidTrickleFragment;
        } else if (std.ascii.eqlIgnoreCase(key, "rport")) {
            const rport = std.fmt.parseInt(u16, extension_value, 10) catch
                return error.InvalidTrickleFragment;
            if (rport == 0) return error.InvalidTrickleFragment;
        } else if (std.ascii.eqlIgnoreCase(key, "ufrag")) {
            validateIceCredential(extension_value, max_ice_ufrag) catch
                return error.InvalidTrickleFragment;
        }
    }
}

fn isCandidateType(text: []const u8) bool {
    return std.ascii.eqlIgnoreCase(text, "host") or
        std.ascii.eqlIgnoreCase(text, "srflx") or
        std.ascii.eqlIgnoreCase(text, "prflx") or
        std.ascii.eqlIgnoreCase(text, "relay");
}

fn isVisibleToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

fn isVisibleLine(text: []const u8) bool {
    for (text) |byte| {
        if (byte < 0x20 or byte > 0x7e) return false;
    }
    return true;
}

fn validateIceCredential(value: []const u8, maximum: usize) SdpError!void {
    if (value.len == 0 or value.len > maximum) {
        return error.InvalidIceCredential;
    }
    for (value) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-' or byte == '_' or byte == '+' or byte == '/';
        if (!allowed) return error.InvalidIceCredential;
    }
}

fn parseHexPair(pair: *const [2]u8) SdpError!u8 {
    const high = std.fmt.charToDigit(pair[0], 16) catch
        return error.InvalidFingerprint;
    const low = std.fmt.charToDigit(pair[1], 16) catch
        return error.InvalidFingerprint;
    return (@as(u8, high) << 4) | low;
}

fn renderCandidate(
    allocator: std.mem.Allocator,
    candidate: types.Candidate,
) (SdpError || error{WriteFailed})![]u8 {
    if (candidate.foundation.len == 0 or
        candidate.foundation.len > 32 or
        candidate.priority == 0 or
        candidate.endpoint.port == 0)
    {
        return error.InvalidCandidate;
    }
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try output.writer.print("a=candidate:{s} 1 udp {d} ", .{
        candidate.foundation,
        candidate.priority,
    });
    switch (candidate.endpoint.address) {
        .ipv4 => |bytes| try output.writer.print("{d}.{d}.{d}.{d}", .{
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
        }),
        .ipv6 => |bytes| {
            var index: usize = 0;
            while (index < bytes.len) : (index += 2) {
                if (index != 0) try output.writer.writeAll(":");
                try output.writer.print("{x:0>2}{x:0>2}", .{
                    bytes[index],
                    bytes[index + 1],
                });
            }
        },
    }
    try output.writer.print(" {d} typ {s} generation 0\r\n", .{
        candidate.endpoint.port,
        candidate.type.label(),
    });
    return output.toOwnedSlice();
}

fn append(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    text: []const u8,
) SdpError!void {
    try output.appendSlice(allocator, text);
}

fn appendAttribute(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    name: []const u8,
    value: []const u8,
) SdpError!void {
    try append(output, allocator, "a=");
    try append(output, allocator, name);
    try append(output, allocator, ":");
    try append(output, allocator, value);
    try append(output, allocator, "\r\n");
}
