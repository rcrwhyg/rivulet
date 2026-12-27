const std = @import("std");
const core = @import("rivulet-core");
const crypto = @import("rivulet-crypto-transport");
const session_mod = @import("webrtc_session.zig");
const listener_mod = @import("webrtc_udp_listener.zig");

pub const Error = session_mod.InitError || session_mod.RegistryError || error{
    InvalidArgument,
};

pub const OfferedSession = struct {
    session: *session_mod.WebRtcRegistrySession,
    answer: []u8,
};

/// Creates an offered registry session and returns the SDP answer. The handler
/// transfers session ownership to the signaling bridge only on success.
pub const OfferHandler = struct {
    context: *anyopaque,
    create: *const fn (
        context: *anyopaque,
        allocator: std.mem.Allocator,
        stream_id: core.StableId,
        role: crypto.webrtc_signaling.SignalingRole,
        offer_sdp: []const u8,
        now_ns: u64,
    ) Error!OfferedSession,
};

pub const OfferResult = struct {
    resource_id: core.StableId,
    answer: []u8,

    pub fn deinit(self: *OfferResult, allocator: std.mem.Allocator) void {
        allocator.free(self.answer);
        self.* = undefined;
    }
};

/// Sans-I/O WHIP/WHEP HTTP signaling bridge. It turns an already-parsed offer
/// into a pending UDP listener resource and closes resources by public id.
/// HTTP framing and authentication stay in the control-plane router.
pub const WebRtcHttpSignaling = struct {
    listener: *listener_mod.WebRtcUdpListener,
    handler: OfferHandler,

    pub fn init(
        listener: *listener_mod.WebRtcUdpListener,
        handler: OfferHandler,
    ) WebRtcHttpSignaling {
        return .{
            .listener = listener,
            .handler = handler,
        };
    }

    pub fn handleOffer(
        self: *WebRtcHttpSignaling,
        allocator: std.mem.Allocator,
        stream_id: core.StableId,
        role: crypto.webrtc_signaling.SignalingRole,
        offer_sdp: []const u8,
        now_ns: u64,
    ) Error!OfferResult {
        if (offer_sdp.len == 0) return error.InvalidArgument;
        const offered = try self.handler.create(
            self.handler.context,
            allocator,
            stream_id,
            role,
            offer_sdp,
            now_ns,
        );
        errdefer allocator.free(offered.answer);
        errdefer {
            if (offered.session.state != .closed and
                offered.session.state != .failed)
            {
                offered.session.close(
                    offered.session.resourceId(),
                    now_ns,
                ) catch {};
            }
            offered.session.deinit();
            allocator.destroy(offered.session);
        }
        try self.listener.registerPendingSession(offered.session);
        return .{
            .resource_id = offered.session.resourceId(),
            .answer = offered.answer,
        };
    }

    pub fn close(
        self: *WebRtcHttpSignaling,
        resource_id: core.StableId,
        now_ns: u64,
    ) Error!bool {
        return self.listener.closeSession(resource_id, now_ns);
    }

    pub fn hasResource(
        self: *const WebRtcHttpSignaling,
        resource_id: core.StableId,
    ) bool {
        return self.listener.hasResource(resource_id);
    }

    pub fn applyTrickleIce(
        self: *WebRtcHttpSignaling,
        resource_id: core.StableId,
        fragment: []const u8,
    ) Error!bool {
        const session = self.listener.sessionForResource(resource_id) orelse
            return false;
        try session.handleTrickleIce(fragment);
        return true;
    }
};
