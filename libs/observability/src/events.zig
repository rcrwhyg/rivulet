const std = @import("std");
const core = @import("rivulet-core");

pub const EventType = enum(u8) {
    stream_created,
    stream_ready,
    stream_live,
    stream_idle,
    stream_draining,
    stream_closed,
    session_opened,
    session_closed,
    session_failed,
    policy_denied,
    metric_history_capacity_warning,
    metric_history_capacity_critical,
    metric_history_capacity_recovered,
    metric_history_save_failed,
    metric_history_save_recovered,

    pub fn label(self: EventType) []const u8 {
        return switch (self) {
            .stream_created => "rivulet.stream.created",
            .stream_ready => "rivulet.stream.ready",
            .stream_live => "rivulet.stream.live",
            .stream_idle => "rivulet.stream.idle",
            .stream_draining => "rivulet.stream.draining",
            .stream_closed => "rivulet.stream.closed",
            .session_opened => "rivulet.session.opened",
            .session_closed => "rivulet.session.closed",
            .session_failed => "rivulet.session.failed",
            .policy_denied => "rivulet.policy.denied",
            .metric_history_capacity_warning => "rivulet.metrics.history.warning",
            .metric_history_capacity_critical => "rivulet.metrics.history.critical",
            .metric_history_capacity_recovered => "rivulet.metrics.history.recovered",
            .metric_history_save_failed => "rivulet.metrics.history.save_failed",
            .metric_history_save_recovered => "rivulet.metrics.history.save_recovered",
        };
    }
};

/// A self-contained bounded subject. Event history must remain valid after a
/// registry record is updated or removed.
pub const EventSubject = struct {
    tenant: [64]u8 = @splat(0),
    namespace: [64]u8 = @splat(0),
    stream_id: [64]u8 = @splat(0),
    tenant_len: u8 = 0,
    namespace_len: u8 = 0,
    stream_id_len: u8 = 0,

    pub fn init(tenant: []const u8, namespace: []const u8, stream_id: []const u8) error{NameTooLong}!EventSubject {
        if (tenant.len > 64 or namespace.len > 64 or stream_id.len > 64) return error.NameTooLong;
        var self: EventSubject = .{};
        @memcpy(self.tenant[0..tenant.len], tenant);
        @memcpy(self.namespace[0..namespace.len], namespace);
        @memcpy(self.stream_id[0..stream_id.len], stream_id);
        self.tenant_len = @intCast(tenant.len);
        self.namespace_len = @intCast(namespace.len);
        self.stream_id_len = @intCast(stream_id.len);
        return self;
    }

    pub fn tenantSlice(self: *const EventSubject) []const u8 {
        return self.tenant[0..self.tenant_len];
    }

    pub fn namespaceSlice(self: *const EventSubject) []const u8 {
        return self.namespace[0..self.namespace_len];
    }

    pub fn streamIdSlice(self: *const EventSubject) []const u8 {
        return self.stream_id[0..self.stream_id_len];
    }
};

pub const EventEnvelope = struct {
    sequence: u64,
    id: core.StableId,
    event_type: EventType,
    at_ns: u64,
    subject: EventSubject,
    detail: [256]u8 = @splat(0),
    detail_len: u16 = 0,

    pub fn detailSlice(self: *const EventEnvelope) []const u8 {
        return self.detail[0..self.detail_len];
    }
};

pub const Subscriber = struct {
    pointer: *anyopaque,
    callback: *const fn (*anyopaque, *const EventEnvelope) void,

    pub fn deliver(self: *const Subscriber, event: *const EventEnvelope) void {
        self.callback(self.pointer, event);
    }
};

/// Writes an Event Envelope as one standards-compliant SSE event. The JSON
/// payload is identical to the Control API event object shape.
pub fn writeSseEvent(event: *const EventEnvelope, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.print("id: {d}\nevent: {s}\ndata: ", .{ event.sequence, event.event_type.label() });

    var json: std.json.Stringify = .{ .writer = writer, .options = .{} };
    try json.beginObject();
    try json.objectField("sequence");
    try json.write(event.sequence);
    try json.objectField("id");
    var id_buffer: [36]u8 = undefined;
    var id_writer: std.Io.Writer = .fixed(&id_buffer);
    try event.id.format(&id_writer);
    try json.write(id_writer.buffered());
    try json.objectField("type");
    try json.write(event.event_type.label());
    try json.objectField("subject");
    try json.beginObject();
    try json.objectField("tenant");
    try json.write(event.subject.tenantSlice());
    try json.objectField("namespace");
    try json.write(event.subject.namespaceSlice());
    try json.objectField("stream_id");
    try json.write(event.subject.streamIdSlice());
    try json.endObject();
    try json.objectField("at_ns");
    try json.write(event.at_ns);
    try json.objectField("detail");
    try json.write(event.detailSlice());
    try json.endObject();
    try writer.writeAll("\n\n");
}

/// Ordered in-memory event history plus immediate subscriber delivery.
///
/// The bus is intentionally not thread-safe; the control-plane runner decides
/// whether to protect it with its execution model.
pub const EventBus = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    random: std.Random,
    events: std.ArrayListUnmanaged(EventEnvelope) = .empty,
    subscribers: std.ArrayListUnmanaged(Subscriber) = .empty,
    next_sequence: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, capacity: usize, random: std.Random) EventBus {
        std.debug.assert(capacity != 0);
        return .{ .allocator = allocator, .capacity = capacity, .random = random };
    }

    pub fn deinit(self: *EventBus) void {
        self.events.deinit(self.allocator);
        self.subscribers.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn subscribe(self: *EventBus, subscriber: Subscriber) error{ OutOfCapacity, OutOfMemory }!void {
        if (self.subscribers.items.len >= 256) return error.OutOfCapacity;
        try self.subscribers.append(self.allocator, subscriber);
    }

    pub fn unsubscribe(self: *EventBus, subscriber: *const Subscriber) bool {
        for (self.subscribers.items, 0..) |*candidate, index| {
            if (candidate.pointer == subscriber.pointer and candidate.callback == subscriber.callback) {
                _ = self.subscribers.swapRemove(index);
                return true;
            }
        }
        return false;
    }

    pub fn publish(
        self: *EventBus,
        event_type: EventType,
        subject: EventSubject,
        detail: []const u8,
        at_ns: u64,
    ) error{ OutOfMemory, NameTooLong }!u64 {
        if (detail.len > 256) return error.NameTooLong;
        const sequence = self.next_sequence;
        self.next_sequence += 1;

        var envelope: EventEnvelope = .{
            .sequence = sequence,
            .id = core.StableId.generate(self.random),
            .event_type = event_type,
            .at_ns = at_ns,
            .subject = subject,
        };
        @memcpy(envelope.detail[0..detail.len], detail);
        envelope.detail_len = @intCast(detail.len);

        // Deliver before storing so a rejected subscriber cannot make state
        // notification appear successful. History remains the source of truth
        // for late subscribers.
        for (self.subscribers.items) |subscriber| subscriber.deliver(&envelope);
        try self.events.append(self.allocator, envelope);
        if (self.events.items.len > self.capacity) _ = self.events.orderedRemove(0);
        return sequence;
    }

    pub fn latestSequence(self: *const EventBus) u64 {
        return if (self.events.items.len == 0) self.next_sequence - 1 else self.events.items[self.events.items.len - 1].sequence;
    }

    pub fn eventsSince(self: *const EventBus, cursor: u64, output: *std.ArrayListUnmanaged(EventEnvelope), allocator: std.mem.Allocator) std.mem.Allocator.Error!void {
        for (self.events.items) |event| {
            if (event.sequence <= cursor) continue;
            try output.append(allocator, event);
        }
    }
};

const Collector = struct {
    events: std.ArrayListUnmanaged(EventEnvelope) = .empty,

    fn deinit(self: *Collector) void {
        self.events.deinit(std.testing.allocator);
        self.* = undefined;
    }

    fn deliver(pointer: *anyopaque, event: *const EventEnvelope) void {
        const self: *Collector = @ptrCast(@alignCast(pointer));
        self.events.append(std.testing.allocator, event.*) catch {};
    }
};

test "event bus preserves order and notifies subscribers" {
    var prng = std.Random.DefaultPrng.init(42);
    var bus = EventBus.init(std.testing.allocator, 4, prng.random());
    defer bus.deinit();

    var collector: Collector = .{};
    defer collector.deinit();
    var subscriber: Subscriber = .{ .pointer = &collector, .callback = Collector.deliver };
    try bus.subscribe(subscriber);

    const subject = try EventSubject.init("tenant", "live", "camera");
    _ = try bus.publish(.stream_created, subject, "created", 10);
    _ = try bus.publish(.stream_live, subject, "live", 20);

    try std.testing.expectEqual(@as(u64, 1), bus.events.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 2), bus.events.items[1].sequence);
    try std.testing.expectEqual(@as(usize, 2), collector.events.items.len);
    try std.testing.expectEqual(EventType.stream_live, collector.events.items[1].event_type);
    try std.testing.expectEqualStrings("live", collector.events.items[1].detailSlice());
    try std.testing.expectEqualStrings("camera", collector.events.items[1].subject.streamIdSlice());
    try std.testing.expectEqualStrings(
        "rivulet.metrics.history.warning",
        EventType.metric_history_capacity_warning.label(),
    );
    try std.testing.expectEqualStrings(
        "rivulet.metrics.history.save_failed",
        EventType.metric_history_save_failed.label(),
    );

    try std.testing.expect(bus.unsubscribe(&subscriber));
    _ = try bus.publish(.stream_closed, subject, "closed", 30);
    try std.testing.expectEqual(@as(usize, 2), collector.events.items.len);
}

test "event history is bounded and self-contained" {
    var prng = std.Random.DefaultPrng.init(43);
    var bus = EventBus.init(std.testing.allocator, 2, prng.random());
    defer bus.deinit();
    const subject = try EventSubject.init("tenant", "live", "camera");

    var sequence: u64 = 0;
    while (sequence < 4) : (sequence += 1) {
        _ = try bus.publish(.stream_created, subject, "event", sequence);
    }
    try std.testing.expectEqual(@as(usize, 2), bus.events.items.len);
    try std.testing.expectEqual(@as(u64, 4), bus.latestSequence());

    var output: std.ArrayListUnmanaged(EventEnvelope) = .empty;
    defer output.deinit(std.testing.allocator);
    try bus.eventsSince(2, &output, std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), output.items.len);
    try std.testing.expectEqual(@as(u64, 3), output.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 4), output.items[1].sequence);
}

test "event envelope renders a complete SSE frame" {
    var prng = std.Random.DefaultPrng.init(44);
    var bus = EventBus.init(std.testing.allocator, 1, prng.random());
    defer bus.deinit();
    const sequence = try bus.publish(.stream_created, try EventSubject.init("t", "n", "s"), "detail", 7);
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try writeSseEvent(&bus.events.items[0], &output.writer);
    const text = output.written();
    try std.testing.expect(std.mem.startsWith(u8, text, "id: 1\nevent: rivulet.stream.created\ndata: "));
    try std.testing.expect(std.mem.indexOf(u8, text, "\"stream_id\":\"s\"") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "\"detail\":\"detail\"}\n\n"));
    try std.testing.expectEqual(@as(u64, 1), sequence);
}
