const std = @import("std");
const media = @import("rivulet-media");
const framing_pkg = @import("rivulet_srt").framing;

pub const StreamRole = enum(u8) {
    publisher,
    subscriber,
};

pub const ParsedStreamId = struct {
    key: media.StreamKey,
    role: StreamRole,
};

/// Parses Rivulet's SRT mapping:
/// `rivulet/{tenant}/{namespace}/{stream_id}?role=publisher`.
pub fn parseStreamId(input: []const u8) framing_pkg.SrtError!ParsedStreamId {
    if (input.len == 0 or input.len > framing_pkg.max_stream_id) {
        return error.InvalidStreamId;
    }
    var path_query = std.mem.splitScalar(u8, input, '?');
    const path = path_query.next() orelse return error.InvalidStreamId;
    var role: StreamRole = .publisher;
    if (path_query.next()) |query| {
        if (path_query.next() != null) return error.InvalidStreamId;
        if (!std.mem.startsWith(u8, query, "role=")) {
            return error.InvalidStreamId;
        }
        const role_text = query["role=".len..];
        if (std.mem.eql(u8, role_text, "publisher")) {
            role = .publisher;
        } else if (std.mem.eql(u8, role_text, "subscriber")) {
            role = .subscriber;
        } else {
            return error.InvalidStreamId;
        }
    }

    var parts = std.mem.splitScalar(u8, path, '/');
    const prefix = parts.next() orelse return error.InvalidStreamId;
    if (!std.mem.eql(u8, prefix, "rivulet")) return error.InvalidStreamId;
    const tenant = try parseComponent(
        parts.next() orelse return error.InvalidStreamId,
    );
    const namespace = try parseComponent(
        parts.next() orelse return error.InvalidStreamId,
    );
    const stream_id = try parseComponent(
        parts.next() orelse return error.InvalidStreamId,
    );
    if (parts.next() != null) return error.InvalidStreamId;
    return .{
        .key = .{
            .tenant = tenant,
            .namespace = namespace,
            .stream_id = stream_id,
        },
        .role = role,
    };
}

pub fn formatStreamId(
    allocator: std.mem.Allocator,
    key: media.StreamKey,
    role: StreamRole,
) (framing_pkg.SrtError || std.mem.Allocator.Error)![]u8 {
    try validateComponent(key.tenant);
    try validateComponent(key.namespace);
    try validateComponent(key.stream_id);
    return std.fmt.allocPrint(
        allocator,
        "rivulet/{s}/{s}/{s}?role={s}",
        .{
            key.tenant,
            key.namespace,
            key.stream_id,
            @tagName(role),
        },
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
}

fn parseComponent(component: []const u8) framing_pkg.SrtError![]const u8 {
    try validateComponent(component);
    return component;
}

fn validateComponent(component: []const u8) framing_pkg.SrtError!void {
    if (component.len == 0 or component.len > framing_pkg.max_stream_component) {
        return error.InvalidStreamId;
    }
    for (component) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-' or byte == '_' or byte == '.';
        if (!allowed) return error.InvalidStreamId;
    }
}

test "Rivulet SRT stream id maps key and role" {
    const parsed = try parseStreamId(
        "rivulet/acme/live/news-1?role=subscriber",
    );
    const expected_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "news-1",
    };
    try std.testing.expect(parsed.key.eql(&expected_key));
    try std.testing.expectEqual(StreamRole.subscriber, parsed.role);

    const key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "news.1_a-b",
    };
    const formatted = try formatStreamId(
        std.testing.allocator,
        key,
        .publisher,
    );
    defer std.testing.allocator.free(formatted);
    const reparsed = try parseStreamId(formatted);
    try std.testing.expect(reparsed.key.eql(&key));
    try std.testing.expectEqual(StreamRole.publisher, reparsed.role);
    try std.testing.expectError(
        error.InvalidStreamId,
        parseStreamId("other/acme/live/news"),
    );
    try std.testing.expectError(
        error.InvalidStreamId,
        parseStreamId("rivulet/acme/live/news..?role=unknown"),
    );
}
