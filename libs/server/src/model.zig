const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");

pub const StreamState = enum(u8) {
    created,
    ready,
    live,
    draining,
};

pub const SessionRole = enum(u8) {
    source,
    consumer,

    pub fn label(self: SessionRole) []const u8 {
        return @tagName(self);
    }
};

/// Phase 2 has only the control-plane protocol. Streaming transports enter the
/// registry as adapters in later phases without changing this core model.
pub const SessionProtocol = enum(u8) {
    control,
    rtmp,
    rtsp,
    srt,
    webrtc,
    mock_source,
    mock_consumer,
};

pub const SessionState = enum(u8) {
    connecting,
    ready,
    live,
    draining,
    failed,

    pub fn label(self: SessionState) []const u8 {
        return @tagName(self);
    }
};

pub const PolicyAction = enum(u8) {
    create_stream,
    update_stream,
    delete_stream,
    publish_session,
    play_session,
    open_session,
    close_session,

    pub fn label(self: PolicyAction) []const u8 {
        return @tagName(self);
    }
};

pub const PolicyDecision = enum(u8) {
    allow,
    deny,
};

pub const PolicyHookError = error{PolicyDenied};

pub const PolicyRequest = struct {
    action: PolicyAction,
    stream_key: ?*const media.StreamKey,
    role: ?SessionRole,
    protocol: ?SessionProtocol,
};

pub const PolicyHook = *const fn (context: *anyopaque, request: *const PolicyRequest) PolicyDecision;

pub const StreamRecord = struct {
    id: core.StableId,
    key: media.StreamKey,
    canonical_key: []u8,
    state: StreamState,
    tracks: std.ArrayListUnmanaged(ControlTrack) = .empty,
    created_ns: u64,
    updated_ns: u64,

    pub fn trackById(self: *const StreamRecord, track_id: []const u8) ?*const ControlTrack {
        for (self.tracks.items) |*track| {
            if (std.mem.eql(u8, track.id, track_id)) return track;
        }
        return null;
    }
};

pub const ControlTrack = struct {
    id: []u8,
    kind: media.TrackKind,
    codec: media.Codec,
    clock_rate: u32,
    payload_format: []u8,
    rtp_channel: ?u8 = null,
    rtp_payload_type: ?u7 = null,
    rtp_ssrc: ?u32 = null,
    sequence_metadata: ?[]u8 = null,
};

pub const SessionRecord = struct {
    id: core.StableId,
    stream_id: core.StableId,
    role: SessionRole,
    protocol: SessionProtocol,
    state: SessionState,
    created_ns: u64,
    updated_ns: u64,
};

pub const TrackInput = struct {
    id: []const u8,
    kind: media.TrackKind,
    codec: media.Codec,
    clock_rate: u32,
    payload_format: []const u8,
};

pub const CreateStreamInput = struct {
    key: media.StreamKey,
    tracks: []const TrackInput = &.{},
};

pub const OpenSessionInput = struct {
    stream_id: core.StableId,
    role: SessionRole,
    protocol: SessionProtocol,
};
