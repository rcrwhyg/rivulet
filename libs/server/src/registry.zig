const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const observability = @import("rivulet-observability");
const model = @import("model.zig");

pub const StreamRecord = model.StreamRecord;
pub const SessionRecord = model.SessionRecord;
pub const ControlTrack = model.ControlTrack;
pub const CreateStreamInput = model.CreateStreamInput;
pub const OpenSessionInput = model.OpenSessionInput;
pub const PolicyAction = model.PolicyAction;
pub const PolicyDecision = model.PolicyDecision;
pub const PolicyHook = model.PolicyHook;
pub const PolicyRequest = model.PolicyRequest;
pub const SessionProtocol = model.SessionProtocol;
pub const SessionRole = model.SessionRole;
pub const SessionState = model.SessionState;
pub const StreamState = model.StreamState;
pub const TrackInput = model.TrackInput;

pub const Registry = struct {
    allocator: std.mem.Allocator,
    max_streams: usize,
    max_sessions_per_stream: usize,
    max_tracks_per_stream: usize,
    random: std.Random,
    events: *observability.EventBus,
    policy_context: ?*anyopaque = null,
    policy_hook: ?PolicyHook = null,
    streams: std.ArrayListUnmanaged(StreamRecord) = .empty,
    sessions: std.ArrayListUnmanaged(SessionRecord) = .empty,

    pub fn init(
        allocator: std.mem.Allocator,
        max_streams: usize,
        max_sessions_per_stream: usize,
        max_tracks_per_stream: usize,
        random: std.Random,
        events: *observability.EventBus,
    ) Registry {
        return .{
            .allocator = allocator,
            .max_streams = max_streams,
            .max_sessions_per_stream = max_sessions_per_stream,
            .max_tracks_per_stream = max_tracks_per_stream,
            .random = random,
            .events = events,
        };
    }

    pub fn deinit(self: *Registry) void {
        for (self.streams.items) |*record| deinitStream(self.allocator, record);
        for (self.sessions.items) |_| {}
        self.streams.deinit(self.allocator);
        self.sessions.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn streamCount(self: *const Registry) usize {
        return self.streams.items.len;
    }

    pub fn sessionCount(self: *const Registry) usize {
        return self.sessions.items.len;
    }

    pub fn sessionCountForStream(self: *const Registry, stream_id: core.StableId) usize {
        var count: usize = 0;
        for (self.sessions.items) |session| {
            if (session.stream_id.eql(stream_id)) count += 1;
        }
        return count;
    }

    pub fn sessionCountForStreamRole(
        self: *const Registry,
        stream_id: core.StableId,
        role: SessionRole,
    ) usize {
        var count: usize = 0;
        for (self.sessions.items) |session| {
            if (!session.stream_id.eql(stream_id)) continue;
            if (session.role != role) continue;
            count += 1;
        }
        return count;
    }

    pub fn sessionById(self: *const Registry, id: core.StableId) ?*const SessionRecord {
        for (self.sessions.items) |*session| {
            if (session.id.eql(id)) return session;
        }
        return null;
    }

    pub fn streamById(self: *const Registry, id: core.StableId) ?*const StreamRecord {
        for (self.streams.items) |*stream| {
            if (stream.id.eql(id)) return stream;
        }
        return null;
    }

    pub fn streamByKey(self: *const Registry, key: *const media.StreamKey) ?*const StreamRecord {
        for (self.streams.items) |*stream| {
            if (stream.key.eql(key)) return stream;
        }
        return null;
    }

    pub fn streamByIdText(self: *const Registry, text: []const u8) core.Error!*const StreamRecord {
        const id = core.StableId.parseCanonical(text) catch return error.InvalidArgument;
        return self.streamById(id) orelse return error.StreamNotFound;
    }

    pub fn sessionsForStream(self: *const Registry, stream_id: core.StableId, output: *std.ArrayListUnmanaged(SessionRecord), allocator: std.mem.Allocator) std.mem.Allocator.Error!void {
        for (self.sessions.items) |session| {
            if (session.stream_id.eql(stream_id)) try output.append(allocator, session);
        }
    }

    pub fn createStream(self: *Registry, input: CreateStreamInput, now_ns: u64) core.Error!*const StreamRecord {
        if (input.key.tenant.len == 0 or input.key.namespace.len == 0 or input.key.stream_id.len == 0) return error.InvalidArgument;
        if (input.key.tenant.len > 64 or input.key.namespace.len > 64 or input.key.stream_id.len > 64) return error.InvalidArgument;
        if (input.tracks.len > self.max_tracks_per_stream) return error.OutOfCapacity;
        try self.authorize(.{
            .action = .create_stream,
            .stream_key = &input.key,
            .role = null,
            .protocol = null,
        });

        const canonical = try canonicalKey(self.allocator, &input.key);
        if (self.findCanonical(canonical)) {
            self.allocator.free(canonical);
            return error.InvalidState;
        }
        if (self.streams.items.len >= self.max_streams) {
            self.allocator.free(canonical);
            return error.OutOfCapacity;
        }

        var record: StreamRecord = .{
            .id = core.StableId.generate(self.random),
            .key = input.key,
            .canonical_key = canonical,
            .state = .created,
            .created_ns = now_ns,
            .updated_ns = now_ns,
        };
        errdefer deinitStream(self.allocator, &record);
        for (input.tracks) |input_track| {
            if (input_track.id.len == 0 or input_track.payload_format.len == 0) return error.InvalidArgument;
            if (record.trackById(input_track.id) != null) return error.InvalidArgument;
            var track: ControlTrack = .{
                .id = try self.allocator.dupe(u8, input_track.id),
                .kind = input_track.kind,
                .codec = input_track.codec,
                .clock_rate = input_track.clock_rate,
                .payload_format = try self.allocator.dupe(u8, input_track.payload_format),
            };
            errdefer deinitTrack(self.allocator, &track);
            try record.tracks.append(self.allocator, track);
        }
        try self.streams.append(self.allocator, record);
        const stored = &self.streams.items[self.streams.items.len - 1];
        try self.emit(.stream_created, try self.subjectFor(&stored.key), "logical stream created", now_ns);
        return stored;
    }

    pub fn setStreamState(self: *Registry, id: core.StableId, state: StreamState, now_ns: u64) core.Error!void {
        const stream = self.mutableStream(id) orelse return error.StreamNotFound;
        try self.authorize(.{
            .action = .update_stream,
            .stream_key = &stream.key,
            .role = null,
            .protocol = null,
        });
        if (stream.state == state) return;
        stream.state = state;
        stream.updated_ns = now_ns;
        const event_type: observability.EventType = switch (state) {
            .created => .stream_created,
            .ready => .stream_ready,
            .live => .stream_live,
            .draining => .stream_draining,
        };
        try self.emit(event_type, try self.subjectFor(&stream.key), @tagName(state), now_ns);
    }

    pub fn authorizeSession(self: *Registry, input: OpenSessionInput, now_ns: u64) core.Error!void {
        const stream = self.streamById(input.stream_id) orelse return error.StreamNotFound;
        try self.authorize(.{
            .action = if (input.role == .source) .publish_session else .play_session,
            .stream_key = &stream.key,
            .role = input.role,
            .protocol = input.protocol,
        });
        var count: usize = 0;
        for (self.sessions.items) |session| {
            if (session.stream_id.eql(input.stream_id)) count += 1;
        }
        if (count >= self.max_sessions_per_stream) return error.OutOfCapacity;
        _ = now_ns;
    }

    pub fn setSessionState(self: *Registry, id: core.StableId, state: SessionState, now_ns: u64) core.Error!void {
        const mutable_session: ?*SessionRecord = mutable: {
            for (self.sessions.items) |*session| {
                if (session.id.eql(id)) break :mutable session;
            }
            return error.SessionNotFound;
        };
        const session = mutable_session.?;
        if (session.state == state) return;
        session.state = state;
        session.updated_ns = now_ns;
        const stream = self.streamById(session.stream_id) orelse return error.StreamNotFound;
        try self.emit(
            if (state == .live) .stream_live else .session_opened,
            try self.subjectFor(&stream.key),
            @tagName(state),
            now_ns,
        );
    }

    pub fn bindTransportMetadata(
        self: *Registry,
        session_id: core.StableId,
        media_kind: media.TrackKind,
        channel: u8,
        payload_type: u7,
        ssrc: ?u32,
        now_ns: u64,
    ) core.Error!*const ControlTrack {
        const registry_session = self.sessionById(session_id) orelse return error.SessionNotFound;
        const stream = self.mutableStream(registry_session.stream_id) orelse return error.StreamNotFound;
        for (stream.tracks.items) |*track| {
            if (track.kind != media_kind) continue;
            if (track.rtp_channel) |existing| {
                if (existing != channel) return error.InvalidState;
            }
            track.rtp_channel = channel;
            track.rtp_payload_type = payload_type;
            track.rtp_ssrc = ssrc;
            stream.updated_ns = now_ns;
            return track;
        }
        return error.TrackNotFound;
    }

    pub fn storeSequenceMetadata(
        self: *Registry,
        stream_id: core.StableId,
        media_kind: media.TrackKind,
        payload: []const u8,
        now_ns: u64,
    ) core.Error!void {
        const stream = self.mutableStream(stream_id) orelse return error.StreamNotFound;
        for (stream.tracks.items) |*track| {
            if (track.kind != media_kind) continue;
            const owned = self.allocator.dupe(u8, payload) catch |err| return err;
            errdefer self.allocator.free(owned);
            if (track.sequence_metadata) |old| self.allocator.free(old);
            track.sequence_metadata = owned;
            stream.updated_ns = now_ns;
            return;
        }
        return error.TrackNotFound;
    }

    pub fn sequenceMetadata(
        self: *const Registry,
        stream_id: core.StableId,
        media_kind: media.TrackKind,
    ) ?[]const u8 {
        const stream = self.streamById(stream_id) orelse return null;
        for (stream.tracks.items) |*track| {
            if (track.kind != media_kind) continue;
            return track.sequence_metadata;
        }
        return null;
    }

    pub fn deleteStream(self: *Registry, id: core.StableId, now_ns: u64) core.Error!void {
        const index = self.streamIndex(id) orelse return error.StreamNotFound;
        const stream = &self.streams.items[index];
        try self.authorize(.{
            .action = .delete_stream,
            .stream_key = &stream.key,
            .role = null,
            .protocol = null,
        });
        for (self.sessions.items) |session| {
            if (session.stream_id.eql(id)) return error.InvalidState;
        }
        try self.emit(.stream_closed, try self.subjectFor(&stream.key), "stream deleted", now_ns);
        var record = self.streams.orderedRemove(index);
        deinitStream(self.allocator, &record);
    }

    pub fn openSession(self: *Registry, input: OpenSessionInput, now_ns: u64) core.Error!*const SessionRecord {
        const stream = self.streamById(input.stream_id) orelse return error.StreamNotFound;
        try self.authorize(.{
            .action = if (input.role == .source) .publish_session else .play_session,
            .stream_key = &stream.key,
            .role = input.role,
            .protocol = input.protocol,
        });
        var count: usize = 0;
        for (self.sessions.items) |session| {
            if (session.stream_id.eql(input.stream_id)) count += 1;
        }
        if (count >= self.max_sessions_per_stream) return error.OutOfCapacity;

        const record: SessionRecord = .{
            .id = core.StableId.generate(self.random),
            .stream_id = input.stream_id,
            .role = input.role,
            .protocol = input.protocol,
            .state = .ready,
            .created_ns = now_ns,
            .updated_ns = now_ns,
        };
        try self.sessions.append(self.allocator, record);
        errdefer {
            const rolled_back = self.rollbackSessionOpen(record.id);
            std.debug.assert(rolled_back);
        }
        try self.emit(.session_opened, try self.subjectFor(&stream.key), @tagName(input.role), now_ns);
        return &self.sessions.items[self.sessions.items.len - 1];
    }

    pub fn rollbackSessionOpen(self: *Registry, id: core.StableId) bool {
        for (self.sessions.items, 0..) |session, index| {
            if (!session.id.eql(id)) continue;
            _ = self.sessions.orderedRemove(index);
            return true;
        }
        return false;
    }

    pub fn closeSession(self: *Registry, id: core.StableId, now_ns: u64) core.Error!void {
        const index: usize = index: {
            for (self.sessions.items, 0..) |session, index| {
                if (session.id.eql(id)) break :index index;
            }
            return error.SessionNotFound;
        };
        const session = self.sessions.items[index];
        const stream = self.streamById(session.stream_id) orelse return error.StreamNotFound;
        try self.authorize(.{
            .action = .close_session,
            .stream_key = &stream.key,
            .role = session.role,
            .protocol = session.protocol,
        });
        try self.emit(.session_closed, try self.subjectFor(&stream.key), @tagName(session.role), now_ns);
        _ = self.sessions.orderedRemove(index);
    }

    fn authorize(self: *Registry, request: PolicyRequest) core.Error!void {
        const hook = self.policy_hook orelse return;
        const decision = hook(self.policy_context.?, &request);
        if (decision == .deny) {
            const subject = if (request.stream_key) |key|
                try self.subjectFor(key)
            else
                try self.subjectFor(&.{ .tenant = "rivulet", .namespace = "control", .stream_id = "policy" });
            try self.emit(.policy_denied, subject, request.action.label(), timestampForPolicy());
            return error.PolicyDenied;
        }
    }

    fn emit(
        self: *Registry,
        event_type: observability.EventType,
        subject: observability.EventSubject,
        detail: []const u8,
        now_ns: u64,
    ) core.Error!void {
        _ = self.events.publish(event_type, subject, detail, now_ns) catch |err| switch (err) {
            error.NameTooLong => return error.InvalidArgument,
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    fn subjectFor(self: *Registry, key: *const media.StreamKey) core.Error!observability.EventSubject {
        _ = self;
        return observability.EventSubject.init(key.tenant, key.namespace, key.stream_id) catch
            return error.InvalidArgument;
    }

    fn mutableStream(self: *Registry, id: core.StableId) ?*StreamRecord {
        for (self.streams.items) |*stream| {
            if (stream.id.eql(id)) return stream;
        }
        return null;
    }

    fn streamIndex(self: *Registry, id: core.StableId) ?usize {
        for (self.streams.items, 0..) |*stream, index| {
            if (stream.id.eql(id)) return index;
        }
        return null;
    }

    fn findCanonical(self: *Registry, canonical: []const u8) bool {
        for (self.streams.items) |*stream| {
            if (std.mem.eql(u8, stream.canonical_key, canonical)) return true;
        }
        return false;
    }
};

fn timestampForPolicy() u64 {
    // Policy rejection events use registry sequence order for timing consistency.
    return 0;
}

fn canonicalKey(allocator: std.mem.Allocator, key: *const media.StreamKey) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "{s}/{s}/{s}", .{ key.tenant, key.namespace, key.stream_id });
}

fn deinitTrack(allocator: std.mem.Allocator, track: *ControlTrack) void {
    allocator.free(track.id);
    allocator.free(track.payload_format);
    if (track.sequence_metadata) |metadata| allocator.free(metadata);
    track.* = undefined;
}

fn deinitStream(allocator: std.mem.Allocator, record: *StreamRecord) void {
    for (record.tracks.items) |*track| deinitTrack(allocator, track);
    record.tracks.deinit(allocator);
    allocator.free(record.canonical_key);
    record.* = undefined;
}

const DenyAll = struct {
    fn check(_: *anyopaque, _: *const PolicyRequest) PolicyDecision {
        return .deny;
    }
};

fn testHook(_: *anyopaque, request: *const PolicyRequest) PolicyDecision {
    return switch (request.action) {
        .create_stream => .allow,
        else => .deny,
    };
}

test "stream lifecycle emits ordered events and removes closed state" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var prng = std.Random.DefaultPrng.init(1001);
    var bus = observability.EventBus.init(arena.allocator(), 64, prng.random());
    var registry = Registry.init(arena.allocator(), 8, 4, 4, prng.random(), &bus);
    defer registry.deinit();

    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const tracks = [_]TrackInput{.{ .id = "v0", .kind = .video, .codec = .h264, .clock_rate = 90_000, .payload_format = "control-h264" }};
    const stream = try registry.createStream(.{ .key = key, .tracks = &tracks }, 10);
    try std.testing.expectEqual(StreamState.created, stream.state);
    try std.testing.expectEqual(@as(usize, 1), registry.streamCount());
    try std.testing.expectEqual(@as(usize, 1), stream.tracks.items.len);

    try registry.setStreamState(stream.id, .ready, 20);
    try registry.setStreamState(stream.id, .live, 30);
    const session = try registry.openSession(.{ .stream_id = stream.id, .role = .consumer, .protocol = .control }, 40);
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCountForStream(stream.id));
    try std.testing.expectEqual(
        @as(usize, 1),
        registry.sessionCountForStreamRole(stream.id, .consumer),
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        registry.sessionCountForStreamRole(stream.id, .source),
    );
    try registry.closeSession(session.id, 50);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCountForStream(stream.id));
    try registry.setStreamState(stream.id, .draining, 60);
    try registry.deleteStream(stream.id, 70);

    try std.testing.expectEqual(@as(usize, 0), registry.streamCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    const expected = [_]observability.EventType{
        .stream_created,
        .stream_ready,
        .stream_live,
        .session_opened,
        .session_closed,
        .stream_draining,
        .stream_closed,
    };
    try std.testing.expectEqual(expected.len, bus.events.items.len);
    for (expected, 0..) |event_type, index| {
        try std.testing.expectEqual(event_type, bus.events.items[index].event_type);
        try std.testing.expectEqual(@as(u64, index + 1), bus.events.items[index].sequence);
    }
}

test "policy hook can deny session changes but allow creation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var prng = std.Random.DefaultPrng.init(1002);
    var bus = observability.EventBus.init(arena.allocator(), 32, prng.random());
    var registry = Registry.init(arena.allocator(), 8, 4, 4, prng.random(), &bus);
    registry.policy_context = @ptrCast(&registry);
    registry.policy_hook = testHook;
    defer registry.deinit();

    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const stream = try registry.createStream(.{ .key = key }, 1);
    try std.testing.expectError(error.PolicyDenied, registry.openSession(.{ .stream_id = stream.id, .role = .consumer, .protocol = .control }, 2));
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(observability.EventType.policy_denied, bus.events.items[1].event_type);
    _ = DenyAll;
}

test "publish and play policy hooks are distinct" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var prng = std.Random.DefaultPrng.init(1003);
    var bus = observability.EventBus.init(arena.allocator(), 32, prng.random());
    var registry = Registry.init(arena.allocator(), 8, 8, 4, prng.random(), &bus);
    defer registry.deinit();

    const Context = struct {
        fn hook(_: *anyopaque, request: *const PolicyRequest) PolicyDecision {
            return switch (request.action) {
                .create_stream, .publish_session => .allow,
                else => .deny,
            };
        }
    };
    registry.policy_context = @ptrCast(&registry);
    registry.policy_hook = Context.hook;

    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const stream = try registry.createStream(.{ .key = key }, 1);
    const source = try registry.openSession(.{
        .stream_id = stream.id,
        .role = .source,
        .protocol = .rtmp,
    }, 2);
    try std.testing.expectEqual(SessionProtocol.rtmp, source.protocol);
    try std.testing.expectError(error.PolicyDenied, registry.openSession(.{
        .stream_id = stream.id,
        .role = .consumer,
        .protocol = .rtsp,
    }, 3));
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    const denied_event = bus.events.items[bus.events.items.len - 1];
    try std.testing.expectEqual(observability.EventType.policy_denied, denied_event.event_type);
    try std.testing.expectEqualStrings("play_session", denied_event.detailSlice());
}
