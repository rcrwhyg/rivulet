//! Structured RFC 8866 SDP parser and renderer.
//!
//! The parser borrows all parsed text from the caller's input and owns only
//! parsed arrays and nested views through an internal arena. Unknown field
//! lines, unknown attributes and line order are preserved. Strict mode follows
//! RFC 8866 structural rules; lenient mode preserves recoverable input and
//! records diagnostics. RFC 4566 compatibility mode selects the legacy
//! time-zone and IPv6-literal grammar where RFC 8866 tightened parsing.

const std = @import("std");
const types = @import("types.zig");

pub const Span = struct {
    start: usize = 0,
    end: usize = 0,

    pub const empty: Span = .{};

    pub fn len(self: Span) usize {
        return if (self.end >= self.start) self.end - self.start else 0;
    }

    pub fn isEmpty(self: Span) bool {
        return self.end <= self.start;
    }

    pub fn slice(self: Span, input: []const u8) ?[]const u8 {
        if (self.start > self.end or self.end > input.len) return null;
        return input[self.start..self.end];
    }

    pub fn emptyAt(offset: usize) Span {
        return .{ .start = offset, .end = offset };
    }
};

pub const Limits = struct {
    max_input_bytes: usize = 64 * 1024,
    max_lines: usize = 512,
    max_attributes: usize = 256,
    max_media: usize = types.max_media,
    max_field_bytes: usize = 1024,
    max_diagnostics: usize = 64,
};

pub const Spec = enum {
    rfc8866,
    rfc4566_compat,
};

pub const Mode = enum {
    strict,
    lenient,
};

pub const ParseOptions = struct {
    spec: Spec = .rfc8866,
    mode: Mode = .strict,
    limits: Limits = .{},
};

pub const ResourceError = error{
    InputTooLarge,
    TooManyLines,
    TooManyAttributes,
    TooManyMedia,
    FieldTooLong,
};

pub const ValidationError = error{
    InvalidNewline,
    InvalidLine,
    MissingRequiredField,
    DuplicateField,
    OutOfOrderField,
    UnexpectedField,
    MissingConnection,
    InvalidVersion,
    InvalidOrigin,
    InvalidSessionName,
    InvalidField,
    InvalidConnection,
    InvalidBandwidth,
    InvalidTime,
    InvalidRepeat,
    InvalidZone,
    InvalidKey,
    InvalidMedia,
    InvalidAttribute,
    MixedExtmapScope,
    InvalidRtpMap,
    InvalidFmtp,
    InvalidExtmap,
    InvalidIceCredential,
    InvalidCandidate,
    InvalidFingerprint,
    InvalidSetup,
    InvalidMid,
    InvalidGroup,
    InvalidRtcpFeedback,
    InvalidRid,
    InvalidSimulcast,
    InvalidNumericAttribute,
};

pub const Error = ResourceError || ValidationError || std.mem.Allocator.Error;
pub const RenderError =
    ValidationError || std.mem.Allocator.Error || error{WriteFailed};

pub const DiagnosticCode = enum {
    bare_lf,
    missing_final_crlf,
    blank_line,
    invalid_line,
    duplicate_field,
    out_of_order_field,
    unexpected_field,
    missing_connection,
    invalid_version,
    invalid_origin,
    invalid_session_name,
    invalid_field,
    invalid_connection,
    invalid_bandwidth,
    invalid_time,
    invalid_repeat,
    invalid_zone,
    invalid_key,
    invalid_media,
    invalid_attribute,
    mixed_extmap_scope,
    invalid_rtpmap,
    invalid_fmtp,
    invalid_extmap,
    invalid_ice_credential,
    invalid_candidate,
    invalid_fingerprint,
    invalid_setup,
    invalid_mid,
    invalid_group,
    invalid_rtcp_feedback,
    invalid_rid,
    invalid_simulcast,
    invalid_numeric_attribute,
};

pub const Diagnostic = struct {
    code: DiagnosticCode,
    line_index: usize,
    line_number: usize,
    span: Span,
};

pub const LineTerminator = enum {
    crlf,
    lf,
    none,
};

pub const LineKind = enum {
    version,
    origin,
    session_name,
    information,
    uri,
    email,
    phone,
    connection,
    bandwidth,
    timing,
    repeat,
    zone,
    key,
    attribute,
    media,
    unknown,
    invalid,
    blank,
};

pub const Scope = union(enum) {
    session,
    media: usize,
};

pub const Line = struct {
    index: usize = 0,
    number: usize = 0,
    scope: Scope = .session,
    kind: LineKind = .unknown,
    key: ?u8 = null,
    value: []const u8 = &.{},
    raw: []const u8 = &.{},
    span: Span = .empty,
    value_span: Span = .empty,
    line_span: Span = .empty,
    terminator: LineTerminator = .crlf,
    diagnostic: ?DiagnosticCode = null,
};

pub const SetupRole = enum(u8) {
    actpass,
    active,
    passive,
    holdconn,
};

pub const RidDirection = enum(u8) {
    send,
    recv,
};

pub const Origin = struct {
    username: []const u8 = &.{},
    session_id: []const u8 = &.{},
    session_version: []const u8 = &.{},
    net_type: []const u8 = &.{},
    address_type: []const u8 = &.{},
    unicast_address: []const u8 = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const Connection = struct {
    net_type: []const u8 = &.{},
    address_type: []const u8 = &.{},
    /// Exact third field, including any `/ttl` or `/count` suffix.
    address: []const u8 = &.{},
    /// Address before optional slash suffixes.
    base_address: []const u8 = &.{},
    ttl: ?u8 = null,
    address_count: ?u32 = null,
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const Bandwidth = struct {
    bandwidth_type: []const u8 = &.{},
    value: []const u8 = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const RepeatTime = struct {
    interval: []const u8 = &.{},
    typed_times: []const []const u8 = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const ZoneAdjustment = struct {
    time: []const u8 = &.{},
    offset: []const u8 = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const TimeDescription = struct {
    start: []const u8 = &.{},
    stop: []const u8 = &.{},
    repeats: []const RepeatTime = &.{},
    zones: []const ZoneAdjustment = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const KeyField = struct {
    method: []const u8 = &.{},
    value: ?[]const u8 = null,
    line_index: usize = 0,
    value_span: Span = .empty,
};

pub const FmtpAttribute = struct {
    format: []const u8 = &.{},
    parameters: []const u8 = &.{},
};

pub const ExtmapAttribute = struct {
    /// RFC 8285 assigns identifier 256 to the two-byte-header appbits field.
    id: u16 = 0,
    direction: ?types.Direction = null,
    uri: []const u8 = &.{},
    attributes: ?[]const u8 = null,
};

pub const GroupAttribute = struct {
    semantics: []const u8 = &.{},
    tags: []const []const u8 = &.{},
};

pub const IceOptionsAttribute = struct {
    tokens: []const []const u8 = &.{},
};

pub const IceCandidate = struct {
    foundation: []const u8 = &.{},
    component: u16 = 0,
    transport: []const u8 = &.{},
    priority: u32 = 0,
    address: []const u8 = &.{},
    port: u16 = 0,
    candidate_type: []const u8 = &.{},
    known_type: ?types.CandidateType = null,
    related_address: ?[]const u8 = null,
    related_port: ?u16 = null,
    tcp_type: ?[]const u8 = null,
    generation: ?u32 = null,
    ufrag: ?[]const u8 = null,
    network_cost: ?u32 = null,
};

pub const FingerprintAttribute = struct {
    hash_function: []const u8 = &.{},
    fingerprint: []const u8 = &.{},
};

pub const RtcpFeedbackAttribute = struct {
    /// Null represents the `*` wildcard payload type.
    payload_type: ?u8 = null,
    feedback: []const u8 = &.{},
};

pub const RidAttribute = struct {
    id: []const u8 = &.{},
    direction: RidDirection = .send,
    restrictions: []const u8 = &.{},
};

pub const SimulcastAlternative = struct {
    id: []const u8 = &.{},
    paused: bool = false,
};

pub const SimulcastStream = struct {
    alternatives: []const SimulcastAlternative = &.{},
};

pub const SimulcastAttribute = struct {
    send: []const SimulcastStream = &.{},
    recv: []const SimulcastStream = &.{},
};

pub const ParsedAttribute = union(enum) {
    none,
    invalid,
    direction: types.Direction,
    rtpmap: types.RtpMap,
    fmtp: FmtpAttribute,
    rtcp_mux,
    rtcp_mux_only,
    extmap: ExtmapAttribute,
    extmap_allow_mixed,
    ice_ufrag: []const u8,
    ice_pwd: []const u8,
    ice_options: IceOptionsAttribute,
    ice_lite,
    candidate: IceCandidate,
    fingerprint: FingerprintAttribute,
    setup: SetupRole,
    mid: []const u8,
    group: GroupAttribute,
    rtcp_fb: RtcpFeedbackAttribute,
    rid: RidAttribute,
    simulcast: SimulcastAttribute,
    sctp_port: u16,
    max_message_size: u32,
    control: []const u8,
};

pub const Attribute = struct {
    name: []const u8 = &.{},
    value: ?[]const u8 = null,
    name_span: Span = .empty,
    value_span: Span = .empty,
    span: Span = .empty,
    line_index: usize = 0,
    line_number: usize = 0,
    parsed: ParsedAttribute = .none,
};

pub const Session = struct {
    version: u8 = 0,
    origin: Origin = .{},
    name: []const u8 = &.{},
    information: ?[]const u8 = null,
    uri: ?[]const u8 = null,
    emails: []const []const u8 = &.{},
    phones: []const []const u8 = &.{},
    connection: ?Connection = null,
    bandwidths: []const Bandwidth = &.{},
    times: []const TimeDescription = &.{},
    key: ?KeyField = null,
    attributes: []const Attribute = &.{},

    pub fn findAttribute(
        self: *const Session,
        name: []const u8,
    ) ?*const Attribute {
        return findAttributeIn(self.attributes, name);
    }
};

pub const MediaDescription = struct {
    media: []const u8 = &.{},
    port: u16 = 0,
    port_count: ?u16 = null,
    protocol: []const u8 = &.{},
    formats: []const []const u8 = &.{},
    information: ?[]const u8 = null,
    connections: []const Connection = &.{},
    bandwidths: []const Bandwidth = &.{},
    key: ?KeyField = null,
    attributes: []const Attribute = &.{},
    line_index: usize = 0,
    value_span: Span = .empty,

    pub fn findAttribute(
        self: *const MediaDescription,
        name: []const u8,
    ) ?*const Attribute {
        return findAttributeIn(self.attributes, name);
    }

    pub fn knownMediaKind(self: *const MediaDescription) ?types.MediaKind {
        return types.MediaKind.parse(self.media);
    }
};

pub fn findAttributeIn(
    attributes: []const Attribute,
    name: []const u8,
) ?*const Attribute {
    for (attributes, 0..) |attribute, index| {
        if (std.mem.eql(u8, attribute.name, name)) return &attributes[index];
    }
    return null;
}

/// Parsed structured SDP document. All parsed strings and spans borrow `raw`;
/// parsed arrays and nested views are owned by the internal arena.
pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    raw: []const u8,
    spec: Spec,
    mode: Mode,
    session: Session,
    media: []const MediaDescription,
    lines: []const Line,
    diagnostics: []const Diagnostic,
    diagnostics_truncated: bool,

    pub fn deinit(self: *Document) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn rawInput(self: *const Document) []const u8 {
        return self.raw;
    }

    /// Renders the preserved physical line sequence with canonical CRLF
    /// endings. Unknown lines, attribute order and raw line bytes are kept.
    pub fn render(
        self: *const Document,
        allocator: std.mem.Allocator,
    ) RenderError![]u8 {
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        for (self.lines) |line| {
            try writer.writeAll(line.raw);
            try writer.writeAll("\r\n");
        }
        return output.toOwnedSlice();
    }
};

/// Parses an RFC 8866 session description in strict mode with default limits.
pub fn parse(
    allocator: std.mem.Allocator,
    input: []const u8,
) Error!Document {
    return parseWithOptions(allocator, input, .{});
}

/// Parses a bounded session description using an explicit specification,
/// validation mode and resource limits. The returned document borrows `input`.
pub fn parseWithOptions(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
) Error!Document {
    if (input.len > options.limits.max_input_bytes) return error.InputTooLarge;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{
        .arena = arena.allocator(),
        .input = input,
        .options = options,
    };
    try parser.run();
    const parts = try parser.finish();
    return .{
        .arena = arena,
        .raw = input,
        .spec = options.spec,
        .mode = options.mode,
        .session = parts.session,
        .media = parts.media,
        .lines = parts.lines,
        .diagnostics = parts.diagnostics,
        .diagnostics_truncated = parts.diagnostics_truncated,
    };
}

/// Renders a caller-built structured session and media list in canonical
/// RFC 8866 field order. Unknown top-level lines are only available through
/// `Document.render`; this function renders the structured model itself.
/// Known attributes, field scopes, connections and time descriptions are
/// validated. The returned bytes are owned by the caller.
pub fn renderModel(
    allocator: std.mem.Allocator,
    session: *const Session,
    media: []const MediaDescription,
) RenderError![]u8 {
    if (session.version != 0) return error.InvalidVersion;
    try validateOriginForRender(&session.origin);
    if (!isByteString(session.name)) return error.InvalidSessionName;
    if (session.information) |value| {
        if (!isByteString(value)) return error.InvalidField;
    }
    if (session.uri) |value| {
        if (!isUriReference(value)) return error.InvalidField;
    }
    if (session.times.len == 0) return error.MissingRequiredField;
    for (media) |description| {
        if (session.connection == null and description.connections.len == 0) {
            return error.MissingConnection;
        }
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;

    try writer.print("v={d}\r\n", .{session.version});
    try writer.print(
        "o={s} {s} {s} {s} {s} {s}\r\n",
        .{
            session.origin.username,
            session.origin.session_id,
            session.origin.session_version,
            session.origin.net_type,
            session.origin.address_type,
            session.origin.unicast_address,
        },
    );
    try writer.print("s={s}\r\n", .{session.name});
    if (session.information) |value| try writer.print("i={s}\r\n", .{value});
    if (session.uri) |value| try writer.print("u={s}\r\n", .{value});
    for (session.emails) |value| {
        if (!isByteString(value) or std.mem.indexOfScalar(u8, value, '@') == null) {
            return error.InvalidField;
        }
        try writer.print("e={s}\r\n", .{value});
    }
    for (session.phones) |value| {
        if (!isByteString(value) or !containsDigit(value)) {
            return error.InvalidField;
        }
        try writer.print("p={s}\r\n", .{value});
    }
    if (session.connection) |connection| {
        try validateConnectionForRender(connection, false);
        try writer.print("c={s} {s} {s}\r\n", .{
            connection.net_type,
            connection.address_type,
            connection.address,
        });
    }
    for (session.bandwidths) |bandwidth| {
        try validateBandwidthForRender(bandwidth);
        try writer.print("b={s}:{s}\r\n", .{
            bandwidth.bandwidth_type,
            bandwidth.value,
        });
    }
    for (session.times) |time| {
        try validateTimeForRender(time);
        try writer.print("t={s} {s}\r\n", .{ time.start, time.stop });
        for (time.repeats) |repeat| {
            try writer.print("r={s}", .{repeat.interval});
            for (repeat.typed_times) |typed_time| {
                try writer.print(" {s}", .{typed_time});
            }
            try writer.writeAll("\r\n");
        }
        if (time.zones.len != 0) {
            try writer.writeAll("z=");
            for (time.zones, 0..) |zone, index| {
                if (index != 0) try writer.writeByte(' ');
                try writer.print("{s} {s}", .{ zone.time, zone.offset });
            }
            try writer.writeAll("\r\n");
        }
    }
    if (session.key) |key| {
        try validateKeyForRender(key);
        try writer.print("k={s}", .{key.method});
        if (key.value) |value| try writer.print(":{s}", .{value});
        try writer.writeAll("\r\n");
    }
    try validateAttributesForRender(allocator, session.attributes, false, &.{});
    const session_direction = directionFromAttributes(session.attributes);
    const session_has_extmap =
        findAttributeIn(session.attributes, "extmap") != null;
    const extmap_scope_mixed = session_has_extmap and
        mediaAttributesHaveExtmap(media);
    for (session.attributes) |attribute| {
        try writer.writeAll("a=");
        try writer.writeAll(attribute.name);
        if (attribute.value) |value| {
            try writer.writeByte(':');
            try writer.writeAll(value);
        }
        try writer.writeAll("\r\n");
    }
    var media_has_extmap = false;
    for (media, 0..) |description, media_index| {
        try validateMediaForRender(description);
        try validateAttributesForRender(
            allocator,
            description.attributes,
            true,
            description.protocol,
        );
        const description_has_extmap =
            findAttributeIn(description.attributes, "extmap") != null;
        if (description_has_extmap) {
            media_has_extmap = true;
        }
        if (!extmap_scope_mixed and
            isRtpBasedProtocol(description.protocol))
        {
            const effective_direction = effectiveMediaDirection(
                session_direction,
                description.attributes,
            );
            if (description_has_extmap) {
                try validateRenderExtmapDirections(
                    description.attributes,
                    effective_direction,
                );
            } else if (session_has_extmap) {
                try validateRenderExtmapDirections(
                    session.attributes,
                    effective_direction,
                );
            }
        }
        if (findAttributeIn(description.attributes, "mid")) |mid_attribute| {
            if (mid_attribute.value) |mid| {
                for (media[0..media_index]) |previous_description| {
                    if (findAttributeIn(
                        previous_description.attributes,
                        "mid",
                    )) |previous_attribute| {
                        if (previous_attribute.value) |previous_mid| {
                            if (std.mem.eql(u8, previous_mid, mid)) {
                                return error.DuplicateField;
                            }
                        }
                    }
                }
            }
        }
        try writer.print("m={s} {d}", .{
            description.media,
            description.port,
        });
        if (description.port_count) |count| {
            try writer.print("/{d}", .{count});
        }
        try writer.print(" {s}", .{description.protocol});
        for (description.formats) |format| {
            try writer.print(" {s}", .{format});
        }
        try writer.writeAll("\r\n");
        if (description.information) |value| {
            if (!isByteString(value)) return error.InvalidField;
            try writer.print("i={s}\r\n", .{value});
        }
        for (description.connections) |connection| {
            try validateConnectionForRender(connection, true);
            try writer.print("c={s} {s} {s}\r\n", .{
                connection.net_type,
                connection.address_type,
                connection.address,
            });
        }
        for (description.bandwidths) |bandwidth| {
            try validateBandwidthForRender(bandwidth);
            try writer.print("b={s}:{s}\r\n", .{
                bandwidth.bandwidth_type,
                bandwidth.value,
            });
        }
        if (description.key) |key| {
            try validateKeyForRender(key);
            try writer.print("k={s}", .{key.method});
            if (key.value) |value| try writer.print(":{s}", .{value});
            try writer.writeAll("\r\n");
        }
        for (description.attributes) |attribute| {
            try writer.writeAll("a=");
            try writer.writeAll(attribute.name);
            if (attribute.value) |value| {
                try writer.writeByte(':');
                try writer.writeAll(value);
            }
            try writer.writeAll("\r\n");
        }
    }
    if (session_has_extmap and media_has_extmap) {
        return error.MixedExtmapScope;
    }
    return output.toOwnedSlice();
}

const Directive = enum {
    none,
    version,
    origin,
    session_name,
    information,
    uri,
    email,
    phone,
    connection,
    bandwidth,
    time,
    repeat,
    zone,
    key,
    attribute,
    media,
};

const TimeBuilder = struct {
    start: []const u8,
    stop: []const u8,
    line_index: usize,
    value_span: Span,
    repeats: std.ArrayListUnmanaged(RepeatTime) = .empty,
    zones: std.ArrayListUnmanaged(ZoneAdjustment) = .empty,
    zone_seen: bool = false,
};

const MediaBuilder = struct {
    media: []const u8 = &.{},
    port: u16 = 0,
    port_count: ?u16 = null,
    protocol: []const u8 = &.{},
    formats: std.ArrayListUnmanaged([]const u8) = .empty,
    information: ?[]const u8 = null,
    connections: std.ArrayListUnmanaged(Connection) = .empty,
    bandwidths: std.ArrayListUnmanaged(Bandwidth) = .empty,
    key: ?KeyField = null,
    attributes: std.ArrayListUnmanaged(Attribute) = .empty,
    line_index: usize = 0,
    value_span: Span = .empty,
    last_rank: u8 = 0,
    saw_information: bool = false,
    saw_key: bool = false,
};

const FinalizedParts = struct {
    session: Session,
    media: []const MediaDescription,
    lines: []const Line,
    diagnostics: []const Diagnostic,
    diagnostics_truncated: bool,
};

const Parser = struct {
    arena: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
    lines: std.ArrayListUnmanaged(Line) = .empty,
    diagnostics: std.ArrayListUnmanaged(Diagnostic) = .empty,
    diagnostics_truncated: bool = false,
    attribute_count: usize = 0,

    saw_version: bool = false,
    version: u8 = 0,
    saw_origin: bool = false,
    origin: Origin = .{},
    saw_name: bool = false,
    session_name: []const u8 = &.{},
    saw_information: bool = false,
    information: ?[]const u8 = null,
    saw_uri: bool = false,
    uri: ?[]const u8 = null,
    emails: std.ArrayListUnmanaged([]const u8) = .empty,
    phones: std.ArrayListUnmanaged([]const u8) = .empty,
    saw_session_connection: bool = false,
    session_connection: ?Connection = null,
    bandwidths: std.ArrayListUnmanaged(Bandwidth) = .empty,
    times: std.ArrayListUnmanaged(TimeBuilder) = .empty,
    saw_timing: bool = false,
    saw_session_key: bool = false,
    session_key: ?KeyField = null,
    session_attributes: std.ArrayListUnmanaged(Attribute) = .empty,
    last_session_rank: u8 = 0,
    last_directive: Directive = .none,
    current_time_index: ?usize = null,
    legacy_zone_seen: bool = false,
    media_builders: std.ArrayListUnmanaged(MediaBuilder) = .empty,

    fn run(self: *Parser) Error!void {
        var cursor: usize = 0;
        while (cursor < self.input.len) {
            if (self.lines.items.len >= self.options.limits.max_lines) {
                return error.TooManyLines;
            }
            const raw_line = scanRawLine(self.input, cursor);
            cursor = raw_line.end;
            const content = self.input[raw_line.start..raw_line.content_end];
            if (content.len > self.options.limits.max_field_bytes) {
                return error.FieldTooLong;
            }

            const scope: Scope = if (self.media_builders.items.len == 0)
                .session
            else
                .{ .media = self.media_builders.items.len - 1 };
            const line_index = self.lines.items.len;
            try self.lines.append(self.arena, .{
                .index = line_index,
                .number = line_index + 1,
                .scope = scope,
                .raw = content,
                .span = .{ .start = raw_line.start, .end = raw_line.content_end },
                .value_span = Span.emptyAt(raw_line.content_end),
                .line_span = .{ .start = raw_line.start, .end = raw_line.end },
                .terminator = raw_line.terminator,
            });
            const line = &self.lines.items[line_index];

            if (line.terminator != .crlf) {
                switch (self.options.mode) {
                    .strict => return error.InvalidNewline,
                    .lenient => {
                        const code: DiagnosticCode = if (line.terminator == .lf)
                            .bare_lf
                        else
                            .missing_final_crlf;
                        try self.diagnose(code, line_index, line.span);
                    },
                }
            }
            if (hasForbiddenLineByte(content)) {
                switch (self.options.mode) {
                    .strict => return error.InvalidLine,
                    .lenient => {
                        try self.diagnose(.invalid_line, line_index, line.span);
                        self.lines.items[line_index].kind = .invalid;
                        continue;
                    },
                }
            }
            if (content.len == 0) {
                switch (self.options.mode) {
                    .strict => return error.InvalidLine,
                    .lenient => {
                        try self.diagnose(.blank_line, line_index, line.span);
                        self.lines.items[line_index].kind = .blank;
                        continue;
                    },
                }
            }
            if (content.len < 2 or content[1] != '=' or
                !isAsciiLetter(content[0]))
            {
                switch (self.options.mode) {
                    .strict => return error.InvalidLine,
                    .lenient => {
                        try self.diagnose(.invalid_line, line_index, line.span);
                        self.lines.items[line_index].kind = .invalid;
                        continue;
                    },
                }
            }

            const key = content[0];
            const value = content[2..];
            line.key = key;
            line.value = value;
            line.value_span = .{
                .start = raw_line.start + 2,
                .end = raw_line.content_end,
            };

            try self.dispatchLine(line_index, key, value);
        }
    }

    fn dispatchLine(
        self: *Parser,
        line_index: usize,
        key: u8,
        value: []const u8,
    ) Error!void {
        if (key == 'm') {
            try self.handleMedia(line_index, value);
            return;
        }
        if (self.media_builders.items.len != 0) {
            switch (key) {
                'i' => try self.handleMediaInformation(line_index, value),
                'c' => try self.handleMediaConnection(line_index, value),
                'b' => try self.handleMediaBandwidth(line_index, value),
                'k' => try self.handleMediaKey(line_index, value),
                'a' => try self.handleAttribute(line_index, value, true),
                'v', 'o', 's', 'u', 'e', 'p', 't', 'r', 'z' => {
                    try self.recordValidationError(
                        error.UnexpectedField,
                        line_index,
                        self.lines.items[line_index].span,
                    );
                    self.lines.items[line_index].kind = .invalid;
                },
                else => self.lines.items[line_index].kind = .unknown,
            }
            return;
        }

        switch (key) {
            'v' => try self.handleVersion(line_index, value),
            'o' => try self.handleOrigin(line_index, value),
            's' => try self.handleSessionName(line_index, value),
            'i' => try self.handleSessionInformation(line_index, value),
            'u' => try self.handleUri(line_index, value),
            'e' => try self.handleEmail(line_index, value),
            'p' => try self.handlePhone(line_index, value),
            'c' => try self.handleSessionConnection(line_index, value),
            'b' => try self.handleBandwidth(line_index, value),
            't' => try self.handleTiming(line_index, value),
            'r' => try self.handleRepeat(line_index, value),
            'z' => try self.handleZone(line_index, value),
            'k' => try self.handleSessionKey(line_index, value),
            'a' => try self.handleAttribute(line_index, value, false),
            else => self.lines.items[line_index].kind = .unknown,
        }
    }

    fn checkSessionOrder(
        self: *Parser,
        rank: u8,
        line_index: usize,
    ) Error!void {
        if (rank < self.last_session_rank) {
            try self.recordValidationError(
                error.OutOfOrderField,
                line_index,
                self.lines.items[line_index].span,
            );
        }
        if (rank > self.last_session_rank) self.last_session_rank = rank;
    }

    fn checkMediaOrder(
        self: *Parser,
        rank: u8,
        line_index: usize,
    ) Error!void {
        if (self.media_builders.items.len == 0) return;
        const media = &self.media_builders.items[
            self.media_builders.items.len - 1
        ];
        if (rank < media.last_rank) {
            try self.recordValidationError(
                error.OutOfOrderField,
                line_index,
                self.lines.items[line_index].span,
            );
        }
        if (rank > media.last_rank) media.last_rank = rank;
    }

    fn handleVersion(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(0, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .version;
        if (self.saw_version) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        if (std.mem.eql(u8, value, "0")) {
            self.saw_version = true;
            self.version = 0;
            self.last_directive = .version;
            return;
        }
        self.saw_version = true;
        try self.recordValidationError(
            error.InvalidVersion,
            line_index,
            line.value_span,
        );
        if (!isDigits(value)) {
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        const parsed_version = std.fmt.parseInt(u8, value, 10) catch {
            self.lines.items[line_index].kind = .invalid;
            return;
        };
        self.version = parsed_version;
        self.last_directive = .version;
    }

    fn handleOrigin(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(1, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .origin;
        if (self.saw_origin) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        self.saw_origin = true;
        self.origin.line_index = line_index;
        self.origin.value_span = line.value_span;
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len != 6) {
            try self.recordValidationError(
                error.InvalidOrigin,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        self.origin = .{
            .username = tokens[0],
            .session_id = tokens[1],
            .session_version = tokens[2],
            .net_type = tokens[3],
            .address_type = tokens[4],
            .unicast_address = tokens[5],
            .line_index = line_index,
            .value_span = line.value_span,
        };
        if (!isNonWsString(tokens[0]) or !isDigits(tokens[1]) or
            !isDigits(tokens[2]) or !isToken(tokens[3]) or
            !isToken(tokens[4]) or !isNonWsString(tokens[5]) or
            !originAddressValid(&self.origin, self.options.spec))
        {
            try self.recordValidationError(
                error.InvalidOrigin,
                line_index,
                line.value_span,
            );
        }
        self.last_directive = .origin;
    }

    fn handleSessionName(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(2, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .session_name;
        if (self.saw_name) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        self.saw_name = true;
        self.session_name = value;
        if (!isByteString(value)) {
            try self.recordValidationError(
                error.InvalidSessionName,
                line_index,
                line.value_span,
            );
        }
        self.last_directive = .session_name;
    }

    fn handleSessionInformation(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(3, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .information;
        if (self.saw_information) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        self.saw_information = true;
        self.information = value;
        if (!isByteString(value)) {
            try self.recordValidationError(
                error.InvalidField,
                line_index,
                line.value_span,
            );
        }
        self.last_directive = .information;
    }

    fn handleUri(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(4, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .uri;
        if (self.saw_uri) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        self.saw_uri = true;
        self.uri = value;
        if (!isUriReference(value)) {
            try self.recordValidationError(
                error.InvalidField,
                line_index,
                line.value_span,
            );
        }
        self.last_directive = .uri;
    }

    fn handleEmail(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(5, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .email;
        if (!isByteString(value) or std.mem.indexOfScalar(u8, value, '@') == null) {
            try self.recordValidationError(
                error.InvalidField,
                line_index,
                line.value_span,
            );
        }
        try self.emails.append(self.arena, value);
        self.last_directive = .email;
    }

    fn handlePhone(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(6, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .phone;
        if (!isByteString(value) or !containsDigit(value)) {
            try self.recordValidationError(
                error.InvalidField,
                line_index,
                line.value_span,
            );
        }
        try self.phones.append(self.arena, value);
        self.last_directive = .phone;
    }

    fn handleSessionConnection(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(7, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .connection;
        if (self.saw_session_connection) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        const connection = try self.parseConnection(line_index, value, false);
        if (connection) |parsed| {
            self.saw_session_connection = true;
            self.session_connection = parsed;
            self.last_directive = .connection;
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn handleBandwidth(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(8, line_index);
        const bandwidth = try self.parseBandwidth(line_index, value);
        if (bandwidth) |parsed| {
            self.lines.items[line_index].kind = .bandwidth;
            try self.bandwidths.append(self.arena, parsed);
            self.last_directive = .bandwidth;
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn handleTiming(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(9, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .timing;
        self.saw_timing = true;
        if (self.options.spec == .rfc4566_compat and self.legacy_zone_seen) {
            try self.recordValidationError(
                error.OutOfOrderField,
                line_index,
                line.span,
            );
            self.legacy_zone_seen = false;
        }
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len != 2) {
            try self.recordValidationError(
                error.InvalidTime,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            self.current_time_index = null;
            return;
        }
        if (!isTimeOrZero(tokens[0]) or !isTimeOrZero(tokens[1])) {
            try self.recordValidationError(
                error.InvalidTime,
                line_index,
                line.value_span,
            );
        }
        try self.times.append(self.arena, .{
            .start = tokens[0],
            .stop = tokens[1],
            .line_index = line_index,
            .value_span = line.value_span,
        });
        self.current_time_index = self.times.items.len - 1;
        self.last_directive = .time;
    }

    fn handleRepeat(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(9, line_index);
        const line = &self.lines.items[line_index];
        if (self.current_time_index == null) {
            try self.recordValidationError(
                error.InvalidRepeat,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        const time_index = self.current_time_index.?;
        if (self.last_directive != .time and self.last_directive != .repeat) {
            try self.recordValidationError(
                error.OutOfOrderField,
                line_index,
                line.span,
            );
        }
        if (self.times.items[time_index].zone_seen) {
            try self.recordValidationError(
                error.InvalidRepeat,
                line_index,
                line.value_span,
            );
        }
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len < 3) {
            try self.recordValidationError(
                error.InvalidRepeat,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        var valid = isRepeatInterval(tokens[0]);
        for (tokens[1..]) |typed_time| {
            if (!isTypedTime(typed_time)) valid = false;
        }
        if (!valid) {
            try self.recordValidationError(
                error.InvalidRepeat,
                line_index,
                line.value_span,
            );
        }
        const typed = try self.copySlice([]const u8, tokens[1..]);
        try self.times.items[time_index].repeats.append(self.arena, .{
            .interval = tokens[0],
            .typed_times = typed,
            .line_index = line_index,
            .value_span = self.lines.items[line_index].value_span,
        });
        self.lines.items[line_index].kind = .repeat;
        self.last_directive = .repeat;
    }

    fn handleZone(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(9, line_index);
        const line = &self.lines.items[line_index];
        if (self.current_time_index == null) {
            try self.recordValidationError(
                error.InvalidZone,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        const time_index = self.current_time_index.?;
        if (self.options.spec == .rfc8866) {
            if (self.last_directive != .repeat or
                self.times.items[time_index].zone_seen)
            {
                try self.recordValidationError(
                    error.InvalidZone,
                    line_index,
                    line.value_span,
                );
            }
        } else {
            if (self.legacy_zone_seen) {
                try self.recordValidationError(
                    error.InvalidZone,
                    line_index,
                    line.value_span,
                );
            }
            self.legacy_zone_seen = true;
        }
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len < 2 or tokens.len % 2 != 0) {
            try self.recordValidationError(
                error.InvalidZone,
                line_index,
                line.value_span,
            );
            self.lines.items[line_index].kind = .invalid;
            return;
        }
        var valid = true;
        var index: usize = 0;
        while (index + 1 < tokens.len) : (index += 2) {
            if (!isNtpTime(tokens[index]) or !isZoneOffset(tokens[index + 1])) {
                valid = false;
            }
        }
        if (!valid) {
            try self.recordValidationError(
                error.InvalidZone,
                line_index,
                line.value_span,
            );
        }
        if (self.options.spec == .rfc4566_compat) {
            for (self.times.items) |*time| {
                index = 0;
                while (index + 1 < tokens.len) : (index += 2) {
                    try time.zones.append(self.arena, .{
                        .time = tokens[index],
                        .offset = tokens[index + 1],
                        .line_index = line_index,
                        .value_span = self.lines.items[line_index].value_span,
                    });
                }
                time.zone_seen = true;
            }
        } else {
            index = 0;
            while (index + 1 < tokens.len) : (index += 2) {
                try self.times.items[time_index].zones.append(self.arena, .{
                    .time = tokens[index],
                    .offset = tokens[index + 1],
                    .line_index = line_index,
                    .value_span = self.lines.items[line_index].value_span,
                });
            }
            self.times.items[time_index].zone_seen = true;
        }
        self.lines.items[line_index].kind = .zone;
        self.last_directive = .zone;
    }

    fn handleSessionKey(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkSessionOrder(10, line_index);
        const line = &self.lines.items[line_index];
        line.kind = .key;
        if (self.saw_session_key) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            return;
        }
        const key = try self.parseKey(line_index, value);
        if (key) |parsed| {
            self.saw_session_key = true;
            self.session_key = parsed;
            self.last_directive = .key;
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn handleMedia(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        if (self.media_builders.items.len == 0) {
            try self.checkSessionOrder(12, line_index);
        }
        if (self.media_builders.items.len >=
            self.options.limits.max_media)
        {
            return error.TooManyMedia;
        }
        const line = &self.lines.items[line_index];
        line.kind = .media;
        const media_index = self.media_builders.items.len;
        line.scope = .{ .media = media_index };
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len < 4) {
            try self.recordValidationError(
                error.InvalidMedia,
                line_index,
                line.value_span,
            );
            var builder = MediaBuilder{
                .line_index = line_index,
                .value_span = self.lines.items[line_index].value_span,
            };
            if (tokens.len > 0) builder.media = tokens[0];
            if (tokens.len > 2) builder.protocol = tokens[2];
            if (tokens.len > 3) {
                for (tokens[3..]) |format| {
                    try builder.formats.append(self.arena, format);
                }
            }
            try self.media_builders.append(self.arena, builder);
            return;
        }
        var port: u16 = 0;
        var port_count: ?u16 = null;
        var port_valid = true;
        const port_spec = parsePortSpec(tokens[1]);
        if (port_spec) |parsed| {
            port = parsed.port;
            port_count = parsed.port_count;
        } else {
            port_valid = false;
        }
        const protocol_valid = isProtocol(tokens[2]);
        var formats_valid = true;
        for (tokens[3..]) |format| {
            if (!isToken(format)) formats_valid = false;
        }
        if (!port_valid or !isToken(tokens[0]) or !protocol_valid or
            !formats_valid)
        {
            try self.recordValidationError(
                error.InvalidMedia,
                line_index,
                self.lines.items[line_index].value_span,
            );
        }
        var builder = MediaBuilder{
            .media = tokens[0],
            .port = port,
            .port_count = port_count,
            .protocol = tokens[2],
            .line_index = line_index,
            .value_span = self.lines.items[line_index].value_span,
        };
        for (tokens[3..]) |format| {
            try builder.formats.append(self.arena, format);
        }
        try self.media_builders.append(self.arena, builder);
    }

    fn handleMediaInformation(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkMediaOrder(1, line_index);
        const media = &self.media_builders.items[
            self.media_builders.items.len - 1
        ];
        self.lines.items[line_index].kind = .information;
        if (media.saw_information) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                self.lines.items[line_index].span,
            );
            return;
        }
        media.saw_information = true;
        media.information = value;
        if (!isByteString(value)) {
            try self.recordValidationError(
                error.InvalidField,
                line_index,
                self.lines.items[line_index].value_span,
            );
        }
    }

    fn handleMediaConnection(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkMediaOrder(2, line_index);
        const connection = try self.parseConnection(line_index, value, true);
        if (connection) |parsed| {
            const media = &self.media_builders.items[
                self.media_builders.items.len - 1
            ];
            self.lines.items[line_index].kind = .connection;
            try media.connections.append(self.arena, parsed);
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn handleMediaBandwidth(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkMediaOrder(3, line_index);
        const bandwidth = try self.parseBandwidth(line_index, value);
        if (bandwidth) |parsed| {
            const media = &self.media_builders.items[
                self.media_builders.items.len - 1
            ];
            self.lines.items[line_index].kind = .bandwidth;
            try media.bandwidths.append(self.arena, parsed);
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn handleMediaKey(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!void {
        try self.checkMediaOrder(4, line_index);
        const media = &self.media_builders.items[
            self.media_builders.items.len - 1
        ];
        self.lines.items[line_index].kind = .key;
        if (media.saw_key) {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                self.lines.items[line_index].span,
            );
            return;
        }
        const key = try self.parseKey(line_index, value);
        if (key) |parsed| {
            media.saw_key = true;
            media.key = parsed;
        } else {
            self.lines.items[line_index].kind = .invalid;
        }
    }

    fn parseConnection(
        self: *Parser,
        line_index: usize,
        value: []const u8,
        allow_multiple: bool,
    ) Error!?Connection {
        return self.parseConnectionWithScope(
            line_index,
            value,
            self.lines.items[line_index].value_span,
            allow_multiple,
        );
    }

    fn parseConnectionWithScope(
        self: *Parser,
        line_index: usize,
        value: []const u8,
        span: Span,
        allow_multiple: bool,
    ) Error!?Connection {
        const tokens = try self.splitFieldTokens(value);
        if (tokens.len != 3) {
            try self.recordValidationError(
                error.InvalidConnection,
                line_index,
                span,
            );
            return null;
        }
        var connection = Connection{
            .net_type = tokens[0],
            .address_type = tokens[1],
            .address = tokens[2],
            .base_address = tokens[2],
            .line_index = line_index,
            .value_span = span,
        };
        const valid = validateConnectionAddress(
            &connection,
            self.options.spec,
            allow_multiple,
        );
        if (!valid) {
            try self.recordValidationError(
                error.InvalidConnection,
                line_index,
                span,
            );
        }
        return connection;
    }

    fn parseBandwidth(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!?Bandwidth {
        const span = self.lines.items[line_index].value_span;
        const colon = std.mem.indexOfScalar(u8, value, ':');
        if (colon == null or colon.? == 0 or colon.? + 1 >= value.len) {
            try self.recordValidationError(
                error.InvalidBandwidth,
                line_index,
                span,
            );
            return null;
        }
        const bw_type = value[0..colon.?];
        const bandwidth = value[colon.? + 1 ..];
        if (!isToken(bw_type) or !isDigits(bandwidth)) {
            try self.recordValidationError(
                error.InvalidBandwidth,
                line_index,
                span,
            );
        }
        return .{
            .bandwidth_type = bw_type,
            .value = bandwidth,
            .line_index = line_index,
            .value_span = span,
        };
    }

    fn parseKey(
        self: *Parser,
        line_index: usize,
        value: []const u8,
    ) Error!?KeyField {
        const span = self.lines.items[line_index].value_span;
        if (value.len == 0) {
            try self.recordValidationError(
                error.InvalidKey,
                line_index,
                span,
            );
            return null;
        }
        const colon = std.mem.indexOfScalar(u8, value, ':');
        const method = if (colon) |index| value[0..index] else value;
        const key_value = if (colon) |index| value[index + 1 ..] else null;
        const valid = isKeyValid(method, key_value);
        if (!valid) {
            try self.recordValidationError(
                error.InvalidKey,
                line_index,
                span,
            );
        }
        return .{
            .method = method,
            .value = key_value,
            .line_index = line_index,
            .value_span = span,
        };
    }

    fn splitFieldTokens(
        self: *Parser,
        value: []const u8,
    ) std.mem.Allocator.Error![]const []const u8 {
        if (value.len == 0) return &.{};
        if (self.options.mode == .strict) {
            var strict_it = std.mem.splitScalar(u8, value, ' ');
            while (strict_it.next()) |token| {
                if (token.len == 0) return &.{};
            }
        }
        var count: usize = 0;
        var counter = std.mem.tokenizeScalar(u8, value, ' ');
        while (counter.next()) |_| count += 1;
        if (count == 0) return &.{};
        const tokens = try self.arena.alloc([]const u8, count);
        var index: usize = 0;
        var iterator = std.mem.tokenizeScalar(u8, value, ' ');
        while (iterator.next()) |token| {
            tokens[index] = token;
            index += 1;
        }
        return tokens;
    }

    fn recordValidationError(
        self: *Parser,
        err: ValidationError,
        line_index: usize,
        span: Span,
    ) Error!void {
        switch (self.options.mode) {
            .strict => return err,
            .lenient => try self.diagnose(
                diagnosticCodeFor(err),
                line_index,
                span,
            ),
        }
    }

    fn diagnose(
        self: *Parser,
        code: DiagnosticCode,
        line_index: usize,
        span: Span,
    ) Error!void {
        if (line_index < self.lines.items.len and
            self.lines.items[line_index].diagnostic == null)
        {
            self.lines.items[line_index].diagnostic = code;
        }
        for (self.diagnostics.items) |existing| {
            if (existing.code == code and
                existing.line_index == line_index and
                existing.span.start == span.start and
                existing.span.end == span.end)
            {
                return;
            }
        }
        if (self.diagnostics.items.len >=
            self.options.limits.max_diagnostics)
        {
            self.diagnostics_truncated = true;
            return;
        }
        try self.diagnostics.append(self.arena, .{
            .code = code,
            .line_index = line_index,
            .line_number = line_index + 1,
            .span = span,
        });
    }

    fn handleAttribute(
        self: *Parser,
        line_index: usize,
        value: []const u8,
        in_media: bool,
    ) Error!void {
        if (in_media) {
            try self.checkMediaOrder(5, line_index);
        } else {
            try self.checkSessionOrder(11, line_index);
        }
        const line = &self.lines.items[line_index];
        line.kind = .attribute;
        if (self.attribute_count >= self.options.limits.max_attributes) {
            return error.TooManyAttributes;
        }
        self.attribute_count += 1;

        const colon = std.mem.indexOfScalar(u8, value, ':');
        const name = if (colon) |index| value[0..index] else value;
        const attr_value: ?[]const u8 = if (colon) |index|
            value[index + 1 ..]
        else
            null;
        const name_span = Span{
            .start = line.value_span.start,
            .end = line.value_span.start + name.len,
        };
        const value_span = if (colon) |index|
            Span{
                .start = line.value_span.start + index + 1,
                .end = line.value_span.end,
            }
        else
            Span.emptyAt(line.value_span.end);

        var attribute = Attribute{
            .name = name,
            .value = attr_value,
            .name_span = name_span,
            .value_span = value_span,
            .span = line.span,
            .line_index = line_index,
            .line_number = line_index + 1,
            .parsed = .none,
        };
        if (!isToken(name)) {
            try self.recordValidationError(
                error.InvalidAttribute,
                line_index,
                line.span,
            );
            attribute.parsed = .invalid;
            try self.appendAttribute(line_index, attribute, in_media);
            return;
        }
        if (colon != null and attr_value.?.len == 0) {
            try self.recordValidationError(
                error.InvalidAttribute,
                line_index,
                value_span,
            );
            attribute.parsed = .invalid;
            try self.appendAttribute(line_index, attribute, in_media);
            return;
        }

        attribute.parsed = parseKnownAttributeValue(
            self.arena,
            self.options.mode,
            self.options.spec,
            name,
            attr_value,
            in_media,
        ) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            try self.recordValidationError(
                @errorCast(err),
                line_index,
                line.span,
            );
            return self.appendInvalidAttribute(line_index, attribute, in_media);
        };
        if (attribute.parsed == .extmap and in_media and
            self.hasSessionExtmap())
        {
            try self.recordValidationError(
                error.MixedExtmapScope,
                line_index,
                line.span,
            );
        }
        if (in_media and attributeProtocolError(
            attribute.parsed,
            self.currentMediaProtocol(),
            true,
        ) != null) {
            try self.recordValidationError(
                error.InvalidAttribute,
                line_index,
                line.span,
            );
        }
        if (isKnownAttribute(attribute.parsed) and
            self.isDuplicateAttribute(attribute.parsed, in_media))
        {
            try self.recordValidationError(
                error.DuplicateField,
                line_index,
                line.span,
            );
            attribute.parsed = .invalid;
        }
        try self.appendAttribute(line_index, attribute, in_media);
    }

    fn appendInvalidAttribute(
        self: *Parser,
        line_index: usize,
        attribute: Attribute,
        in_media: bool,
    ) Error!void {
        var invalid = attribute;
        invalid.parsed = .invalid;
        try self.appendAttribute(line_index, invalid, in_media);
    }

    fn appendAttribute(
        self: *Parser,
        line_index: usize,
        attribute: Attribute,
        in_media: bool,
    ) Error!void {
        if (in_media) {
            const media = &self.media_builders.items[
                self.media_builders.items.len - 1
            ];
            try media.attributes.append(self.arena, attribute);
        } else {
            try self.session_attributes.append(self.arena, attribute);
            self.last_directive = .attribute;
        }
        self.lines.items[line_index].kind = .attribute;
    }

    fn attributesForScope(
        self: *Parser,
        in_media: bool,
    ) []const Attribute {
        if (in_media) {
            if (self.media_builders.items.len == 0) return &.{};
            return self.media_builders.items[
                self.media_builders.items.len - 1
            ].attributes.items;
        }
        return self.session_attributes.items;
    }

    fn isDuplicateAttribute(
        self: *Parser,
        candidate: ParsedAttribute,
        in_media: bool,
    ) bool {
        for (self.attributesForScope(in_media)) |attribute| {
            if (!sameAttributeIdentity(attribute.parsed, candidate)) continue;
            return true;
        }
        if (!in_media) return false;
        const candidate_mid = switch (candidate) {
            .mid => |mid| mid,
            else => return false,
        };
        for (self.media_builders.items) |media| {
            for (media.attributes.items) |attribute| {
                switch (attribute.parsed) {
                    .mid => |existing| {
                        if (std.mem.eql(u8, existing, candidate_mid)) {
                            return true;
                        }
                    },
                    else => {},
                }
            }
        }
        return false;
    }

    fn hasSessionExtmap(self: *Parser) bool {
        for (self.session_attributes.items) |attribute| {
            if (attribute.parsed == .extmap) return true;
        }
        return false;
    }

    fn currentMediaProtocol(self: *Parser) []const u8 {
        if (self.media_builders.items.len == 0) return &.{};
        return self.media_builders.items[
            self.media_builders.items.len - 1
        ].protocol;
    }

    fn validateExtmapDirections(
        self: *Parser,
        attributes: []const Attribute,
        stream_direction: types.Direction,
    ) Error!void {
        for (attributes) |attribute| {
            const extmap = switch (attribute.parsed) {
                .extmap => |value| value,
                else => continue,
            };
            const direction = extmap.direction orelse continue;
            if (!extmapDirectionCompatible(stream_direction, direction)) {
                try self.recordValidationError(
                    error.InvalidExtmap,
                    attribute.line_index,
                    attribute.span,
                );
            }
        }
    }

    fn copySlice(
        self: *Parser,
        comptime T: type,
        items: []const T,
    ) std.mem.Allocator.Error![]const T {
        if (items.len == 0) return &.{};
        return try self.arena.dupe(T, items);
    }

    fn finish(self: *Parser) Error!FinalizedParts {
        if (!self.saw_version or !self.saw_origin or !self.saw_name or
            !self.saw_timing)
        {
            return error.MissingRequiredField;
        }
        const session_direction = directionFromAttributes(
            self.session_attributes.items,
        );
        const session_has_extmap = hasParsedExtmap(
            self.session_attributes.items,
        );
        var media_has_any_extmap = false;
        for (self.media_builders.items) |media| {
            if (hasParsedExtmap(media.attributes.items)) {
                media_has_any_extmap = true;
                break;
            }
        }
        const extmap_scope_mixed = session_has_extmap and media_has_any_extmap;

        for (self.media_builders.items) |media| {
            if (self.session_connection == null and
                media.connections.items.len == 0)
            {
                try self.recordValidationError(
                    error.MissingConnection,
                    media.line_index,
                    media.value_span,
                );
            }
            if (media.connections.items.len > 1) {
                for (media.connections.items) |connection| {
                    if (!connectionIsMulticast(
                        connection,
                        self.options.spec,
                    )) {
                        try self.recordValidationError(
                            error.InvalidConnection,
                            connection.line_index,
                            connection.value_span,
                        );
                    }
                }
            }
            if (isSctpProtocol(media.protocol)) {
                const valid_shape =
                    std.ascii.eqlIgnoreCase(media.media, "application") and
                    media.formats.items.len == 1;
                var has_sctp_port = false;
                for (media.attributes.items) |attribute| {
                    if (std.mem.eql(u8, attribute.name, "sctp-port")) {
                        has_sctp_port = true;
                        break;
                    }
                }
                if (!valid_shape or !has_sctp_port) {
                    try self.recordValidationError(
                        error.InvalidMedia,
                        media.line_index,
                        media.value_span,
                    );
                }
            }
            if (isRtpBasedProtocol(media.protocol)) {
                const media_has_extmap = hasParsedExtmap(
                    media.attributes.items,
                );
                for (media.attributes.items) |attribute| {
                    switch (attribute.parsed) {
                        .simulcast => |simulcast| {
                            if (!simulcastReferencesValid(
                                media.attributes.items,
                                simulcast,
                            )) {
                                try self.recordValidationError(
                                    error.InvalidSimulcast,
                                    attribute.line_index,
                                    attribute.span,
                                );
                            }
                        },
                        else => {},
                    }
                }
                if (!extmap_scope_mixed) {
                    const effective_direction = effectiveMediaDirection(
                        session_direction,
                        media.attributes.items,
                    );
                    if (media_has_extmap) {
                        try self.validateExtmapDirections(
                            media.attributes.items,
                            effective_direction,
                        );
                    } else if (session_has_extmap) {
                        try self.validateExtmapDirections(
                            self.session_attributes.items,
                            effective_direction,
                        );
                    }
                }
            }
        }

        const times = try self.arena.alloc(
            TimeDescription,
            self.times.items.len,
        );
        for (self.times.items, 0..) |builder, index| {
            times[index] = .{
                .start = builder.start,
                .stop = builder.stop,
                .repeats = try self.copySlice(
                    RepeatTime,
                    builder.repeats.items,
                ),
                .zones = try self.copySlice(
                    ZoneAdjustment,
                    builder.zones.items,
                ),
                .line_index = builder.line_index,
                .value_span = builder.value_span,
            };
        }

        const media_list = try self.arena.alloc(
            MediaDescription,
            self.media_builders.items.len,
        );
        for (self.media_builders.items, 0..) |builder, index| {
            media_list[index] = .{
                .media = builder.media,
                .port = builder.port,
                .port_count = builder.port_count,
                .protocol = builder.protocol,
                .formats = try self.copySlice(
                    []const u8,
                    builder.formats.items,
                ),
                .information = builder.information,
                .connections = try self.copySlice(
                    Connection,
                    builder.connections.items,
                ),
                .bandwidths = try self.copySlice(
                    Bandwidth,
                    builder.bandwidths.items,
                ),
                .key = builder.key,
                .attributes = try self.copySlice(
                    Attribute,
                    builder.attributes.items,
                ),
                .line_index = builder.line_index,
                .value_span = builder.value_span,
            };
        }

        return .{
            .session = .{
                .version = self.version,
                .origin = self.origin,
                .name = self.session_name,
                .information = self.information,
                .uri = self.uri,
                .emails = try self.copySlice(
                    []const u8,
                    self.emails.items,
                ),
                .phones = try self.copySlice(
                    []const u8,
                    self.phones.items,
                ),
                .connection = self.session_connection,
                .bandwidths = try self.copySlice(
                    Bandwidth,
                    self.bandwidths.items,
                ),
                .times = times,
                .key = self.session_key,
                .attributes = try self.copySlice(
                    Attribute,
                    self.session_attributes.items,
                ),
            },
            .media = media_list,
            .lines = try self.copySlice(Line, self.lines.items),
            .diagnostics = try self.copySlice(
                Diagnostic,
                self.diagnostics.items,
            ),
            .diagnostics_truncated = self.diagnostics_truncated,
        };
    }
};

const RawLine = struct {
    start: usize,
    content_end: usize,
    end: usize,
    terminator: LineTerminator,
};

fn scanRawLine(input: []const u8, cursor: usize) RawLine {
    const newline = std.mem.indexOfScalarPos(u8, input, cursor, '\n');
    if (newline) |index| {
        const is_crlf = index > cursor and input[index - 1] == '\r';
        return .{
            .start = cursor,
            .content_end = if (is_crlf) index - 1 else index,
            .end = index + 1,
            .terminator = if (is_crlf) .crlf else .lf,
        };
    }
    return .{
        .start = cursor,
        .content_end = input.len,
        .end = input.len,
        .terminator = .none,
    };
}

fn hasForbiddenLineByte(content: []const u8) bool {
    for (content) |byte| {
        if (byte == 0 or byte == '\r' or byte == '\n') return true;
    }
    return false;
}

fn isAsciiLetter(byte: u8) bool {
    return (byte >= 'a' and byte <= 'z') or
        (byte >= 'A' and byte <= 'Z');
}

fn isAsciiAlphanumeric(byte: u8) bool {
    return isAsciiLetter(byte) or (byte >= '0' and byte <= '9');
}

fn isDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isDecimalWithoutLeadingZero(text: []const u8) bool {
    if (!isDigits(text)) return false;
    return text.len == 1 or text[0] != '0';
}

fn containsDigit(text: []const u8) bool {
    for (text) |byte| {
        if (byte >= '0' and byte <= '9') return true;
    }
    return false;
}

fn isTokenChar(byte: u8) bool {
    if (isAsciiAlphanumeric(byte)) return true;
    return std.mem.indexOfScalar(
        u8,
        "!#$%&'*+-.^_`{|}~",
        byte,
    ) != null;
}

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isTokenChar(byte)) return false;
    }
    return true;
}

fn isNonWsString(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte <= 0x20 or byte == 0x7f) return false;
    }
    return true;
}

fn isVcharString(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

fn isIceChar(byte: u8) bool {
    return isAsciiAlphanumeric(byte) or byte == '+' or byte == '/';
}

fn isByteString(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte == 0 or byte == '\r' or byte == '\n') return false;
    }
    return true;
}

fn isUriReference(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte <= 0x20 or byte == 0x7f) return false;
    }
    return true;
}

fn isAbsoluteUri(text: []const u8) bool {
    if (!isUriReference(text)) return false;
    const colon = std.mem.indexOfScalar(u8, text, ':') orelse return false;
    if (colon == 0 or !isAsciiLetter(text[0])) return false;
    for (text[1..colon]) |byte| {
        if (!isAsciiAlphanumeric(byte) and byte != '+' and
            byte != '-' and byte != '.')
        {
            return false;
        }
    }
    return true;
}

fn isRtcpFeedbackId(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isAsciiAlphanumeric(byte) and byte != '-' and byte != '_') {
            return false;
        }
    }
    return true;
}

fn isProtocol(text: []const u8) bool {
    if (text.len == 0) return false;
    var parts = std.mem.splitScalar(u8, text, '/');
    while (parts.next()) |part| {
        if (!isToken(part)) return false;
    }
    return true;
}

fn isNtpTime(text: []const u8) bool {
    if (text.len < 10) return false;
    if (text[0] < '1' or text[0] > '9') return false;
    for (text[1..]) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isTimeOrZero(text: []const u8) bool {
    return std.mem.eql(u8, text, "0") or isNtpTime(text);
}

fn isTypedTime(text: []const u8) bool {
    if (text.len == 0) return false;
    const end = if (text[text.len - 1] == 'd' or
        text[text.len - 1] == 'h' or
        text[text.len - 1] == 'm' or
        text[text.len - 1] == 's')
        text.len - 1
    else
        text.len;
    if (end == 0) return false;
    for (text[0..end]) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isRepeatInterval(text: []const u8) bool {
    if (text.len == 0) return false;
    const unit_end = if (text[text.len - 1] == 'd' or
        text[text.len - 1] == 'h' or
        text[text.len - 1] == 'm' or
        text[text.len - 1] == 's')
        text.len - 1
    else
        text.len;
    if (unit_end == 0) return false;
    if (text[0] < '1' or text[0] > '9') return false;
    for (text[1..unit_end]) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

fn isZoneOffset(text: []const u8) bool {
    if (text.len == 0) return false;
    const body = if (text[0] == '-') text[1..] else text;
    return isTypedTime(body);
}

fn isBase64(text: []const u8) bool {
    if (text.len == 0) return true;
    const pad_count: usize = blk: {
        if (text.len >= 1 and text[text.len - 1] == '=') {
            if (text.len >= 2 and text[text.len - 2] == '=') break :blk 2;
            break :blk 1;
        }
        break :blk 0;
    };
    if (text.len % 4 != 0) return false;
    const data = text[0 .. text.len - pad_count];
    for (data) |byte| {
        if (!isAsciiAlphanumeric(byte) and byte != '+' and byte != '/') {
            return false;
        }
    }
    return true;
}

fn looksLikeIp4(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if ((byte < '0' or byte > '9') and byte != '.') return false;
    }
    return true;
}

fn validateConnectionAddress(
    connection: *Connection,
    spec: Spec,
    allow_multiple: bool,
) bool {
    if (!isToken(connection.net_type) or
        !isToken(connection.address_type) or
        !isNonWsString(connection.address))
    {
        return false;
    }
    const ip4 = std.ascii.eqlIgnoreCase(connection.address_type, "IP4");
    const ip6 = std.ascii.eqlIgnoreCase(connection.address_type, "IP6");
    if (!ip4 and !ip6) return true;
    if (!parseConnectionAddress(connection, ip4, spec)) return false;
    return allow_multiple or connection.address_count == null;
}

fn parseConnectionAddress(
    connection: *Connection,
    ip4: bool,
    spec: Spec,
) bool {
    const address = connection.address;
    const slash = std.mem.indexOfScalar(u8, address, '/');
    const base = if (slash) |index| address[0..index] else address;
    const suffix = if (slash) |index| address[index + 1 ..] else null;
    if (base.len == 0) return false;
    if (suffix) |value| {
        if (value.len == 0) return false;
    }
    connection.base_address = base;
    connection.ttl = null;
    connection.address_count = null;

    if (ip4) {
        if (std.mem.indexOfScalar(u8, base, ':') != null) return false;
        if (!looksLikeIp4(base)) return suffix == null;
        const parsed: ?std.Io.net.IpAddress =
            std.Io.net.IpAddress.parse(base, 0) catch null;
        const octets = switch (parsed orelse return false) {
            .ip4 => |address_value| address_value.bytes,
            .ip6 => return false,
        };
        if (octets[0] >= 224 and octets[0] <= 239) {
            const suffix_value = suffix orelse return false;
            const slash_count = std.mem.indexOfScalar(u8, suffix_value, '/');
            const ttl_text = if (slash_count) |index|
                suffix_value[0..index]
            else
                suffix_value;
            if (!isValidTtl(ttl_text)) return false;
            connection.ttl = std.fmt.parseInt(u8, ttl_text, 10) catch
                return false;
            if (slash_count) |index| {
                const count = parsePositiveCount(
                    suffix_value[index + 1 ..],
                ) orelse return false;
                connection.address_count = count;
            }
            return true;
        }
        if (octets[0] >= 240) return false;
        return suffix == null;
    }

    if (std.mem.indexOfScalar(u8, base, ':') != null) {
        var multicast = false;
        if (std.Io.net.IpAddress.parse(base, 0)) |parsed| {
            const octets = switch (parsed) {
                .ip6 => |address_value| address_value.bytes,
                .ip4 => return false,
            };
            multicast = octets[0] == 0xff;
        } else |_| {
            if (spec != .rfc4566_compat or !isLegacyIp6Address(base)) {
                return false;
            }
            multicast = legacyIp6IsMulticast(base);
        }
        if (!multicast) return suffix == null;
        if (suffix) |count_text| {
            const count = parsePositiveCount(count_text) orelse return false;
            connection.address_count = count;
        }
        return true;
    }
    if (looksLikeIp4(base)) return false;
    return suffix == null;
}

fn isValidTtl(text: []const u8) bool {
    if (!isDigits(text) or text.len > 3) return false;
    return text.len == 1 or (text[0] >= '1' and text[0] <= '9');
}

fn parsePositiveCount(text: []const u8) ?u32 {
    if (!isDecimalWithoutLeadingZero(text)) return null;
    const count = std.fmt.parseInt(u32, text, 10) catch return null;
    if (count == 0) return null;
    return count;
}

fn isLegacyIp6Address(text: []const u8) bool {
    if (text.len == 0) return false;
    if (std.mem.indexOfScalar(u8, text, '.') != null) {
        const last_colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse
            return false;
        const head = text[0..last_colon];
        const ip4_text = text[last_colon + 1 ..];
        if (!isUnicastIp4Literal(ip4_text)) return false;
        return isLegacyIp6Hexpart(head);
    }
    return isLegacyIp6Hexpart(text);
}

fn isLegacyIp6Hexpart(text: []const u8) bool {
    if (text.len < 2 or std.mem.indexOfScalar(u8, text, ':') == null) {
        return false;
    }
    if (std.mem.indexOf(u8, text, ":::") != null) return false;
    if (std.mem.indexOf(u8, text, "::")) |index| {
        if (std.mem.indexOfPos(u8, text, index + 2, "::") != null) {
            return false;
        }
        const left = text[0..index];
        const right = text[index + 2 ..];
        if (left.len != 0 and !isLegacyHexseq(left)) return false;
        if (right.len != 0 and !isLegacyHexseq(right)) return false;
        return true;
    }
    return isLegacyHexseq(text);
}

fn isLegacyHexseq(text: []const u8) bool {
    if (text.len == 0) return false;
    var groups = std.mem.splitScalar(u8, text, ':');
    while (groups.next()) |group| {
        if (group.len == 0 or group.len > 4) return false;
        for (group) |byte| {
            if (!isHexDigit(byte)) return false;
        }
    }
    return true;
}

fn legacyIp6IsMulticast(text: []const u8) bool {
    if (text.len == 0 or text[0] == ':') return false;
    const colon = std.mem.indexOfScalar(u8, text, ':') orelse return false;
    const first = text[0..colon];
    if (first.len == 0 or first.len > 4) return false;
    var value: u16 = 0;
    for (first) |byte| {
        const digit: u16 = switch (byte) {
            '0'...'9' => @as(u16, byte - '0'),
            'a'...'f' => @as(u16, byte - 'a' + 10),
            'A'...'F' => @as(u16, byte - 'A' + 10),
            else => return false,
        };
        value = (value << 4) | digit;
    }
    return (value >> 8) == 0xff;
}

fn isUnicastIp4Literal(
    text: []const u8,
) bool {
    if (!looksLikeIp4(text)) return false;
    const parsed: ?std.Io.net.IpAddress =
        std.Io.net.IpAddress.parse(text, 0) catch null;
    return switch (parsed orelse return false) {
        .ip4 => |address| address.bytes[0] < 224,
        .ip6 => false,
    };
}

fn isKeyValid(method: []const u8, value: ?[]const u8) bool {
    if (!isToken(method)) return false;
    if (equal(method, "prompt")) return value == null;
    if (equal(method, "base64")) {
        const value_slice = value orelse return false;
        return isBase64(value_slice);
    }
    const parsed = value orelse return false;
    if (!isByteString(parsed)) return false;
    if (equal(method, "clear")) return true;
    if (equal(method, "uri")) return isUriReference(parsed);
    return false;
}

fn validateOriginForRender(origin: *const Origin) ValidationError!void {
    if (!isNonWsString(origin.username) or
        !isDigits(origin.session_id) or
        !isDigits(origin.session_version) or
        !isToken(origin.net_type) or
        !isToken(origin.address_type) or
        !isNonWsString(origin.unicast_address))
    {
        return error.InvalidOrigin;
    }
    if (!originAddressValid(origin, .rfc8866)) return error.InvalidOrigin;
}

fn originAddressValid(
    origin: *const Origin,
    spec: Spec,
) bool {
    const address = origin.unicast_address;
    if (!isNonWsString(address)) return false;
    if (std.mem.indexOfScalar(u8, address, '/') != null) return false;
    const ip4 = std.ascii.eqlIgnoreCase(origin.address_type, "IP4");
    const ip6 = std.ascii.eqlIgnoreCase(origin.address_type, "IP6");
    if (!ip4 and !ip6) return true;
    if (ip4) {
        if (std.mem.indexOfScalar(u8, address, ':') != null) return false;
        if (!looksLikeIp4(address)) return true;
        return isUnicastIp4Literal(address);
    }
    if (std.mem.indexOfScalar(u8, address, ':') != null) {
        if (std.Io.net.IpAddress.parse(address, 0)) |parsed| {
            return switch (parsed) {
                .ip6 => |address_value| address_value.bytes[0] != 0xff,
                .ip4 => false,
            };
        } else |_| {
            if (spec != .rfc4566_compat or !isLegacyIp6Address(address)) {
                return false;
            }
            return !legacyIp6IsMulticast(address);
        }
    }
    if (looksLikeIp4(address)) return false;
    return true;
}

fn connectionIsMulticast(
    connection: Connection,
    spec: Spec,
) bool {
    const address = connection.address;
    const slash = std.mem.indexOfScalar(u8, address, '/');
    const base = if (slash) |index| address[0..index] else address;
    const ip4 = std.ascii.eqlIgnoreCase(connection.address_type, "IP4");
    const ip6 = std.ascii.eqlIgnoreCase(connection.address_type, "IP6");
    if (ip4) {
        if (!looksLikeIp4(base)) return false;
        const parsed: ?std.Io.net.IpAddress =
            std.Io.net.IpAddress.parse(base, 0) catch null;
        return switch (parsed orelse return false) {
            .ip4 => |value| value.bytes[0] >= 224 and value.bytes[0] <= 239,
            .ip6 => false,
        };
    }
    if (!ip6 or std.mem.indexOfScalar(u8, base, ':') == null) return false;
    if (std.Io.net.IpAddress.parse(base, 0)) |parsed| {
        return switch (parsed) {
            .ip6 => |value| value.bytes[0] == 0xff,
            .ip4 => false,
        };
    } else |_| {
        return spec == .rfc4566_compat and isLegacyIp6Address(base) and
            legacyIp6IsMulticast(base);
    }
}

fn validateConnectionForRender(
    connection: Connection,
    allow_multiple: bool,
) ValidationError!void {
    var copy = connection;
    if (!validateConnectionAddress(&copy, .rfc8866, allow_multiple)) {
        return error.InvalidConnection;
    }
}

fn validateBandwidthForRender(
    bandwidth: Bandwidth,
) ValidationError!void {
    if (!isToken(bandwidth.bandwidth_type) or !isDigits(bandwidth.value)) {
        return error.InvalidBandwidth;
    }
}

fn validateTimeForRender(time: TimeDescription) ValidationError!void {
    if (!isTimeOrZero(time.start) or !isTimeOrZero(time.stop)) {
        return error.InvalidTime;
    }
    if (time.zones.len != 0 and time.repeats.len == 0) {
        return error.InvalidZone;
    }
    for (time.repeats) |repeat| {
        if (!isRepeatInterval(repeat.interval)) {
            return error.InvalidRepeat;
        }
        if (repeat.typed_times.len < 2) return error.InvalidRepeat;
        for (repeat.typed_times) |typed_time| {
            if (!isTypedTime(typed_time)) return error.InvalidRepeat;
        }
    }
    for (time.zones) |zone| {
        if (!isNtpTime(zone.time) or !isZoneOffset(zone.offset)) {
            return error.InvalidZone;
        }
    }
}

fn validateKeyForRender(key: KeyField) ValidationError!void {
    if (!isKeyValid(key.method, key.value)) return error.InvalidKey;
}

fn validateAttributeForRender(
    attribute: Attribute,
) ValidationError!void {
    if (!isToken(attribute.name)) return error.InvalidAttribute;
    if (attribute.value) |value| {
        if (!isByteString(value)) return error.InvalidAttribute;
    }
}

fn isSctpProtocol(protocol: []const u8) bool {
    return std.mem.eql(u8, protocol, "UDP/DTLS/SCTP") or
        std.mem.eql(u8, protocol, "TCP/DTLS/SCTP");
}

fn isRtpBasedProtocol(protocol: []const u8) bool {
    var components = std.mem.splitScalar(u8, protocol, '/');
    while (components.next()) |component| {
        if (std.mem.eql(u8, component, "RTP")) return true;
    }
    return false;
}

fn isSctpOnlyAttribute(parsed: ParsedAttribute) bool {
    return switch (parsed) {
        .sctp_port, .max_message_size => true,
        else => false,
    };
}

fn isRtpScopedAttribute(parsed: ParsedAttribute) bool {
    return switch (parsed) {
        .rtpmap, .extmap, .rtcp_fb, .rid, .simulcast => true,
        else => false,
    };
}

fn attributeProtocolError(
    parsed: ParsedAttribute,
    protocol: []const u8,
    in_media: bool,
) ?ValidationError {
    if (!in_media) return null;
    if (isSctpOnlyAttribute(parsed) and !isSctpProtocol(protocol)) {
        return error.InvalidAttribute;
    }
    if (isRtpScopedAttribute(parsed) and !isRtpBasedProtocol(protocol)) {
        return error.InvalidAttribute;
    }
    return null;
}

fn isExtmapNegotiationId(id: u16) bool {
    return id >= 4096 and id <= 4351;
}

fn directionFromAttributes(
    attributes: []const Attribute,
) ?types.Direction {
    for (attributes) |attribute| {
        if (attribute.value != null) continue;
        if (types.Direction.parse(attribute.name)) |direction| {
            return direction;
        }
    }
    return null;
}

fn effectiveMediaDirection(
    session_direction: ?types.Direction,
    media_attributes: []const Attribute,
) types.Direction {
    return directionFromAttributes(media_attributes) orelse
        session_direction orelse .sendrecv;
}

/// RFC 8285 Section 7 compatibility matrix:
/// - an inactive stream may carry any explicit extension direction;
/// - an inactive extension is compatible with every stream direction;
/// - sendrecv extensions are compatible with either active one-way stream;
/// - sendonly/recvonly extmaps conflict with the opposite one-way stream.
fn extmapDirectionCompatible(
    stream_direction: types.Direction,
    extmap_direction: types.Direction,
) bool {
    if (stream_direction == .inactive or
        extmap_direction == .inactive or
        stream_direction == .sendrecv or
        extmap_direction == .sendrecv)
    {
        return true;
    }
    return stream_direction == extmap_direction;
}

fn hasParsedExtmap(attributes: []const Attribute) bool {
    for (attributes) |attribute| {
        if (attribute.parsed == .extmap) return true;
    }
    return false;
}

fn mediaAttributesHaveExtmap(
    media: []const MediaDescription,
) bool {
    for (media) |description| {
        if (findAttributeIn(description.attributes, "extmap") != null) {
            return true;
        }
    }
    return false;
}

fn ridDirectionForId(
    attributes: []const Attribute,
    id: []const u8,
) ?RidDirection {
    for (attributes) |attribute| {
        switch (attribute.parsed) {
            .rid => |rid| {
                if (std.mem.eql(u8, rid.id, id)) return rid.direction;
            },
            else => {},
        }
    }
    return null;
}

fn simulcastListReferencesValid(
    attributes: []const Attribute,
    streams: []const SimulcastStream,
    expected_direction: RidDirection,
) bool {
    for (streams) |stream| {
        for (stream.alternatives) |alternative| {
            const direction = ridDirectionForId(
                attributes,
                alternative.id,
            ) orelse return false;
            if (direction != expected_direction) return false;
        }
    }
    return true;
}

fn simulcastReferencesValid(
    attributes: []const Attribute,
    simulcast: SimulcastAttribute,
) bool {
    return simulcastListReferencesValid(
        attributes,
        simulcast.send,
        .send,
    ) and simulcastListReferencesValid(
        attributes,
        simulcast.recv,
        .recv,
    );
}

fn validateAttributesForRender(
    allocator: std.mem.Allocator,
    attributes: []const Attribute,
    in_media: bool,
    protocol: []const u8,
) RenderError!void {
    if (attributes.len == 0) return;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var validated_attributes: std.ArrayListUnmanaged(Attribute) = .empty;
    for (attributes) |attribute| {
        try validateAttributeForRender(attribute);
        const parsed = parseKnownAttributeValue(
            arena.allocator(),
            .strict,
            .rfc8866,
            attribute.name,
            attribute.value,
            in_media,
        ) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return @errorCast(err);
        };
        if (!isKnownAttribute(parsed)) continue;
        if (attributeProtocolError(parsed, protocol, in_media)) |err| {
            return err;
        }
        for (validated_attributes.items) |existing| {
            if (sameAttributeIdentity(existing.parsed, parsed)) {
                return error.DuplicateField;
            }
        }
        var validated = attribute;
        validated.parsed = parsed;
        try validated_attributes.append(arena.allocator(), validated);
    }
    for (validated_attributes.items) |attribute| {
        switch (attribute.parsed) {
            .simulcast => |simulcast| {
                if (!simulcastReferencesValid(
                    validated_attributes.items,
                    simulcast,
                )) {
                    return error.InvalidSimulcast;
                }
            },
            else => {},
        }
    }
}

fn validateRenderExtmapDirections(
    attributes: []const Attribute,
    stream_direction: types.Direction,
) ValidationError!void {
    for (attributes) |attribute| {
        if (!std.mem.eql(u8, attribute.name, "extmap")) continue;
        const value = attribute.value orelse return error.InvalidExtmap;
        const extmap = try parseExtmapValue(.strict, value);
        const direction = extmap.direction orelse continue;
        if (!extmapDirectionCompatible(stream_direction, direction)) {
            return error.InvalidExtmap;
        }
    }
}

fn validateMediaForRender(
    media: MediaDescription,
) ValidationError!void {
    if (!isToken(media.media) or !isProtocol(media.protocol) or
        media.formats.len == 0)
    {
        return error.InvalidMedia;
    }
    if (media.port_count) |count| {
        if (count == 0) return error.InvalidMedia;
    }
    for (media.formats) |format| {
        if (!isToken(format)) return error.InvalidMedia;
    }
    if (isSctpProtocol(media.protocol)) {
        if (!std.ascii.eqlIgnoreCase(media.media, "application") or
            media.formats.len != 1 or
            findAttributeIn(media.attributes, "sctp-port") == null)
        {
            return error.InvalidMedia;
        }
    }
    if (media.information) |value| {
        if (!isByteString(value)) return error.InvalidField;
    }
    for (media.connections) |connection| {
        try validateConnectionForRender(connection, true);
    }
    if (media.connections.len > 1) {
        for (media.connections) |connection| {
            if (!connectionIsMulticast(connection, .rfc8866)) {
                return error.InvalidConnection;
            }
        }
    }
    for (media.bandwidths) |bandwidth| {
        try validateBandwidthForRender(bandwidth);
    }
    if (media.key) |key| try validateKeyForRender(key);
    for (media.attributes) |attribute| {
        try validateAttributeForRender(attribute);
    }
}

const PortSpec = struct {
    port: u16,
    port_count: ?u16,
};

fn parsePortSpec(text: []const u8) ?PortSpec {
    if (text.len == 0) return null;
    const slash = std.mem.indexOfScalar(u8, text, '/');
    const port_text = if (slash) |index| text[0..index] else text;
    if (!isDigits(port_text)) return null;
    const port = std.fmt.parseInt(u16, port_text, 10) catch return null;
    var port_count: ?u16 = null;
    if (slash) |index| {
        const count_text = text[index + 1 ..];
        if (!isDecimalWithoutLeadingZero(count_text)) return null;
        if (std.mem.indexOfScalar(u8, count_text, '/') != null) return null;
        const count = std.fmt.parseInt(u16, count_text, 10) catch return null;
        if (count == 0) return null;
        port_count = count;
    }
    return .{ .port = port, .port_count = port_count };
}

fn diagnosticCodeFor(err: ValidationError) DiagnosticCode {
    return switch (err) {
        error.InvalidNewline, error.InvalidLine => .invalid_line,
        error.MissingRequiredField => .invalid_field,
        error.DuplicateField => .duplicate_field,
        error.OutOfOrderField => .out_of_order_field,
        error.UnexpectedField => .unexpected_field,
        error.MissingConnection => .missing_connection,
        error.InvalidVersion => .invalid_version,
        error.InvalidOrigin => .invalid_origin,
        error.InvalidSessionName => .invalid_session_name,
        error.InvalidField => .invalid_field,
        error.InvalidConnection => .invalid_connection,
        error.InvalidBandwidth => .invalid_bandwidth,
        error.InvalidTime => .invalid_time,
        error.InvalidRepeat => .invalid_repeat,
        error.InvalidZone => .invalid_zone,
        error.InvalidKey => .invalid_key,
        error.InvalidMedia => .invalid_media,
        error.InvalidAttribute => .invalid_attribute,
        error.MixedExtmapScope => .mixed_extmap_scope,
        error.InvalidRtpMap => .invalid_rtpmap,
        error.InvalidFmtp => .invalid_fmtp,
        error.InvalidExtmap => .invalid_extmap,
        error.InvalidIceCredential => .invalid_ice_credential,
        error.InvalidCandidate => .invalid_candidate,
        error.InvalidFingerprint => .invalid_fingerprint,
        error.InvalidSetup => .invalid_setup,
        error.InvalidMid => .invalid_mid,
        error.InvalidGroup => .invalid_group,
        error.InvalidRtcpFeedback => .invalid_rtcp_feedback,
        error.InvalidRid => .invalid_rid,
        error.InvalidSimulcast => .invalid_simulcast,
        error.InvalidNumericAttribute => .invalid_numeric_attribute,
    };
}

fn sameOptionalText(
    left: ?[]const u8,
    right: ?[]const u8,
) bool {
    if (left == null or right == null) {
        return left == null and right == null;
    }
    return std.mem.eql(u8, left.?, right.?);
}

fn sameAttributeIdentity(
    existing: ParsedAttribute,
    candidate: ParsedAttribute,
) bool {
    return switch (candidate) {
        .direction => switch (existing) {
            .direction => true,
            else => false,
        },
        .rtpmap => |value| switch (existing) {
            .rtpmap => |other| other.payload_type == value.payload_type,
            else => false,
        },
        .fmtp => |value| switch (existing) {
            .fmtp => |other| std.mem.eql(
                u8,
                other.format,
                value.format,
            ),
            else => false,
        },
        .extmap => |value| switch (existing) {
            .extmap => |other| same_extmap: {
                if (std.mem.eql(u8, other.uri, value.uri) and
                    sameOptionalText(other.attributes, value.attributes))
                {
                    break :same_extmap true;
                }
                break :same_extmap other.id == value.id and
                    !isExtmapNegotiationId(value.id);
            },
            else => false,
        },
        .ice_ufrag => switch (existing) {
            .ice_ufrag => true,
            else => false,
        },
        .ice_pwd => switch (existing) {
            .ice_pwd => true,
            else => false,
        },
        .setup => switch (existing) {
            .setup => true,
            else => false,
        },
        .mid => switch (existing) {
            .mid => true,
            else => false,
        },
        .rid => |value| switch (existing) {
            .rid => |other| std.mem.eql(u8, other.id, value.id),
            else => false,
        },
        .simulcast => switch (existing) {
            .simulcast => true,
            else => false,
        },
        .sctp_port => switch (existing) {
            .sctp_port => true,
            else => false,
        },
        .max_message_size => switch (existing) {
            .max_message_size => true,
            else => false,
        },
        else => false,
    };
}

const AttributeUsage = enum {
    media_only,
    session_only,
    both,
};

fn knownAttributeUsage(name: []const u8) ?AttributeUsage {
    if (equal(name, "rtpmap") or equal(name, "fmtp") or
        equal(name, "rtcp-mux") or equal(name, "rtcp-mux-only") or
        equal(name, "rtcp-fb") or equal(name, "candidate") or
        equal(name, "mid") or equal(name, "rid") or
        equal(name, "simulcast") or equal(name, "sctp-port") or
        equal(name, "max-message-size"))
    {
        return .media_only;
    }
    if (equal(name, "ice-lite") or equal(name, "group")) {
        return .session_only;
    }
    if (equal(name, "sendrecv") or equal(name, "sendonly") or
        equal(name, "recvonly") or equal(name, "inactive") or
        equal(name, "extmap") or equal(name, "extmap-allow-mixed") or
        equal(name, "ice-ufrag") or equal(name, "ice-pwd") or
        equal(name, "ice-options") or equal(name, "fingerprint") or
        equal(name, "setup") or equal(name, "control"))
    {
        return .both;
    }
    return null;
}

fn isKnownAttribute(parsed: ParsedAttribute) bool {
    return switch (parsed) {
        .none, .invalid => false,
        else => true,
    };
}

fn parseKnownAttributeValue(
    arena: std.mem.Allocator,
    mode: Mode,
    spec: Spec,
    name: []const u8,
    value: ?[]const u8,
    in_media: bool,
) (ValidationError || std.mem.Allocator.Error)!ParsedAttribute {
    const usage = knownAttributeUsage(name) orelse return .none;
    if (usage == .media_only and !in_media) return error.InvalidAttribute;
    if (usage == .session_only and in_media) return error.InvalidAttribute;

    if (types.Direction.parse(name)) |direction| {
        if (value != null) return error.InvalidAttribute;
        return .{ .direction = direction };
    }
    if (equal(name, "rtcp-mux")) {
        if (value != null) return error.InvalidAttribute;
        return .rtcp_mux;
    }
    if (equal(name, "rtcp-mux-only")) {
        if (value != null) return error.InvalidAttribute;
        return .rtcp_mux_only;
    }
    if (equal(name, "ice-lite")) {
        if (value != null) return error.InvalidAttribute;
        return .ice_lite;
    }
    if (equal(name, "extmap-allow-mixed")) {
        if (value != null) return error.InvalidAttribute;
        return .extmap_allow_mixed;
    }

    const parsed_value = value orelse return error.InvalidAttribute;
    if (equal(name, "rtpmap")) {
        const map = types.parseRtpMap(parsed_value) catch
            return error.InvalidRtpMap;
        return .{ .rtpmap = map };
    }
    if (equal(name, "fmtp")) {
        return .{ .fmtp = try parseFmtpValue(parsed_value) };
    }
    if (equal(name, "extmap")) {
        return .{ .extmap = try parseExtmapValue(mode, parsed_value) };
    }
    if (equal(name, "ice-ufrag")) {
        try validateIceCredential(parsed_value, 4, 256);
        return .{ .ice_ufrag = parsed_value };
    }
    if (equal(name, "ice-pwd")) {
        try validateIceCredential(parsed_value, 22, 256);
        return .{ .ice_pwd = parsed_value };
    }
    if (equal(name, "ice-options")) {
        return .{ .ice_options = try parseIceOptionsValue(
            arena,
            mode,
            parsed_value,
        ) };
    }
    if (equal(name, "candidate")) {
        return .{ .candidate = try parseCandidateValue(
            arena,
            mode,
            spec,
            parsed_value,
        ) };
    }
    if (equal(name, "fingerprint")) {
        return .{ .fingerprint = try parseFingerprintValue(
            arena,
            mode,
            parsed_value,
        ) };
    }
    if (equal(name, "setup")) {
        return .{ .setup = try parseSetupValue(parsed_value) };
    }
    if (equal(name, "mid")) {
        if (!isToken(parsed_value)) return error.InvalidMid;
        return .{ .mid = parsed_value };
    }
    if (equal(name, "group")) {
        return .{ .group = try parseGroupValue(
            arena,
            mode,
            parsed_value,
        ) };
    }
    if (equal(name, "rtcp-fb")) {
        return .{ .rtcp_fb = try parseRtcpFeedbackValue(
            mode,
            parsed_value,
        ) };
    }
    if (equal(name, "rid")) {
        return .{ .rid = try parseRidValue(mode, parsed_value) };
    }
    if (equal(name, "simulcast")) {
        return .{ .simulcast = try parseSimulcastValue(
            arena,
            mode,
            parsed_value,
        ) };
    }
    if (equal(name, "sctp-port")) {
        if (!isDecimalWithoutLeadingZero(parsed_value)) {
            return error.InvalidNumericAttribute;
        }
        const port = std.fmt.parseInt(u16, parsed_value, 10) catch
            return error.InvalidNumericAttribute;
        return .{ .sctp_port = port };
    }
    if (equal(name, "max-message-size")) {
        if (!isDecimalWithoutLeadingZero(parsed_value)) {
            return error.InvalidNumericAttribute;
        }
        const size = std.fmt.parseInt(u32, parsed_value, 10) catch
            return error.InvalidNumericAttribute;
        return .{ .max_message_size = size };
    }
    if (equal(name, "control")) {
        if (!isNonWsString(parsed_value)) return error.InvalidAttribute;
        return .{ .control = parsed_value };
    }
    return .none;
}

fn parseFmtpValue(value: []const u8) ValidationError!FmtpAttribute {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidFmtp;
    if (space == 0 or space + 1 >= value.len) return error.InvalidFmtp;
    const format = value[0..space];
    const parameters = value[space + 1 ..];
    if (!isToken(format) or !isByteString(parameters)) {
        return error.InvalidFmtp;
    }
    return .{ .format = format, .parameters = parameters };
}

fn parseExtmapValue(
    mode: Mode,
    value: []const u8,
) ValidationError!ExtmapAttribute {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidExtmap;
    if (space == 0 or space + 1 >= value.len) return error.InvalidExtmap;
    const id_part = value[0..space];
    var rest = value[space + 1 ..];
    if (mode == .strict) {
        if (rest[0] == ' ') return error.InvalidExtmap;
    } else {
        rest = std.mem.trimStart(u8, rest, " ");
        if (rest.len == 0) return error.InvalidExtmap;
    }
    const uri_end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const uri = rest[0..uri_end];
    if (!isAbsoluteUri(uri)) return error.InvalidExtmap;
    var attributes: ?[]const u8 = null;
    if (uri_end < rest.len) {
        const tail = rest[uri_end + 1 ..];
        if (tail.len == 0) {
            if (mode == .strict) return error.InvalidExtmap;
        } else {
            attributes = tail;
        }
    }
    const slash = std.mem.indexOfScalar(u8, id_part, '/');
    const id_text = if (slash) |index| id_part[0..index] else id_part;
    if (!isDigits(id_text) or id_text.len > 5) return error.InvalidExtmap;
    const id = std.fmt.parseInt(u16, id_text, 10) catch
        return error.InvalidExtmap;
    if (id == 0 or (id > 256 and !isExtmapNegotiationId(id))) {
        return error.InvalidExtmap;
    }
    var direction: ?types.Direction = null;
    if (slash) |index| {
        if (index + 1 >= id_part.len) return error.InvalidExtmap;
        direction = types.Direction.parse(id_part[index + 1 ..]) orelse
            return error.InvalidExtmap;
    }
    return .{
        .id = id,
        .direction = direction,
        .uri = uri,
        .attributes = attributes,
    };
}

fn validateIceCredential(
    value: []const u8,
    minimum: usize,
    maximum: usize,
) ValidationError!void {
    if (value.len < minimum or value.len > maximum) {
        return error.InvalidIceCredential;
    }
    for (value) |byte| {
        if (!isIceChar(byte)) return error.InvalidIceCredential;
    }
}

fn isIceText(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isIceChar(byte)) return false;
    }
    return true;
}

fn parseIceOptionsValue(
    arena: std.mem.Allocator,
    mode: Mode,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)!IceOptionsAttribute {
    const tokens = (try splitValueTokens(arena, value, mode)) orelse
        return error.InvalidAttribute;
    for (tokens) |token| {
        if (!isIceText(token)) return error.InvalidAttribute;
    }
    return .{ .tokens = tokens };
}

const CandidateExtensionStage = enum {
    initial,
    after_raddr,
    after_rport,
    extensions,
};

fn parseCandidateValue(
    arena: std.mem.Allocator,
    mode: Mode,
    spec: Spec,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)!IceCandidate {
    const tokens = (try splitValueTokens(arena, value, mode)) orelse
        return error.InvalidCandidate;
    if (tokens.len < 8 or tokens.len % 2 != 0) return error.InvalidCandidate;
    const foundation = tokens[0];
    if (foundation.len > 32 or !isIceText(foundation)) {
        return error.InvalidCandidate;
    }
    if (!isDigits(tokens[1]) or tokens[1].len > 3) {
        return error.InvalidCandidate;
    }
    const component = std.fmt.parseInt(u16, tokens[1], 10) catch
        return error.InvalidCandidate;
    if (component == 0 or component > 256) return error.InvalidCandidate;
    if (!isToken(tokens[2])) return error.InvalidCandidate;
    const transport_is_tcp = std.ascii.eqlIgnoreCase(tokens[2], "TCP");
    if (!isDigits(tokens[3]) or tokens[3].len > 10) {
        return error.InvalidCandidate;
    }
    const priority = std.fmt.parseInt(u32, tokens[3], 10) catch
        return error.InvalidCandidate;
    if (priority == 0 or priority > 2_147_483_647) {
        return error.InvalidCandidate;
    }
    if (!candidateAddressValid(tokens[4], spec)) return error.InvalidCandidate;
    if (!isDigits(tokens[5])) return error.InvalidCandidate;
    const port = std.fmt.parseInt(u16, tokens[5], 10) catch
        return error.InvalidCandidate;
    if (port == 0) return error.InvalidCandidate;
    if (!std.ascii.eqlIgnoreCase(tokens[6], "typ")) {
        return error.InvalidCandidate;
    }
    if (!isToken(tokens[7])) return error.InvalidCandidate;

    var candidate = IceCandidate{
        .foundation = foundation,
        .component = component,
        .transport = tokens[2],
        .priority = priority,
        .address = tokens[4],
        .port = port,
        .candidate_type = tokens[7],
        .known_type = candidateTypeFromToken(tokens[7]),
    };
    var index: usize = 8;
    var stage: CandidateExtensionStage = .initial;
    var saw_tcptype = false;
    while (index < tokens.len) : (index += 2) {
        const key = tokens[index];
        const value_token = tokens[index + 1];
        if (!isToken(key) or !isVcharString(value_token)) {
            return error.InvalidCandidate;
        }
        if (equal(key, "raddr")) {
            if (stage != .initial or
                !candidateAddressValid(value_token, spec))
            {
                return error.InvalidCandidate;
            }
            candidate.related_address = value_token;
            stage = .after_raddr;
        } else if (equal(key, "rport")) {
            if (stage != .initial and stage != .after_raddr) {
                return error.InvalidCandidate;
            }
            if (!isDigits(value_token)) return error.InvalidCandidate;
            const parsed = std.fmt.parseInt(u16, value_token, 10) catch
                return error.InvalidCandidate;
            if (parsed == 0) return error.InvalidCandidate;
            candidate.related_port = parsed;
            stage = .after_rport;
        } else {
            if (equal(key, "tcptype")) {
                if (stage == .extensions or !transport_is_tcp or saw_tcptype or
                    !isTcpType(value_token))
                {
                    return error.InvalidCandidate;
                }
                saw_tcptype = true;
                candidate.tcp_type = value_token;
                stage = .extensions;
            } else {
                stage = .extensions;
                if (equal(key, "generation")) {
                    if (isDigits(value_token)) {
                        candidate.generation = std.fmt.parseInt(
                            u32,
                            value_token,
                            10,
                        ) catch null;
                    }
                } else if (equal(key, "ufrag")) {
                    candidate.ufrag = value_token;
                } else if (equal(key, "network-cost")) {
                    if (isDigits(value_token)) {
                        candidate.network_cost = std.fmt.parseInt(
                            u32,
                            value_token,
                            10,
                        ) catch null;
                    }
                }
            }
        }
    }
    if (transport_is_tcp and !saw_tcptype) return error.InvalidCandidate;
    return candidate;
}

fn isTcpType(text: []const u8) bool {
    return std.ascii.eqlIgnoreCase(text, "active") or
        std.ascii.eqlIgnoreCase(text, "passive") or
        std.ascii.eqlIgnoreCase(text, "so");
}

fn candidateAddressValid(
    text: []const u8,
    spec: Spec,
) bool {
    if (!isNonWsString(text) or
        std.mem.indexOfScalar(u8, text, '/') != null)
    {
        return false;
    }
    if (std.mem.indexOfScalar(u8, text, ':') != null) {
        if (std.Io.net.IpAddress.parse(text, 0)) |parsed| {
            return switch (parsed) {
                .ip6 => |address_value| address_value.bytes[0] != 0xff,
                .ip4 => false,
            };
        } else |_| {
            if (spec != .rfc4566_compat or !isLegacyIp6Address(text)) {
                return false;
            }
            return !legacyIp6IsMulticast(text);
        }
    }
    if (!looksLikeIp4(text)) return true;
    return isUnicastIp4Literal(text);
}

fn candidateTypeFromToken(token: []const u8) ?types.CandidateType {
    if (std.ascii.eqlIgnoreCase(token, "host")) return .host;
    if (std.ascii.eqlIgnoreCase(token, "srflx")) return .server_reflexive;
    if (std.ascii.eqlIgnoreCase(token, "prflx")) return .peer_reflexive;
    if (std.ascii.eqlIgnoreCase(token, "relay")) return .relayed;
    return null;
}

fn parseFingerprintValue(
    arena: std.mem.Allocator,
    mode: Mode,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)!FingerprintAttribute {
    const tokens = (try splitValueTokens(arena, value, mode)) orelse
        return error.InvalidFingerprint;
    if (tokens.len != 2) return error.InvalidFingerprint;
    if (!isToken(tokens[0]) or !isFingerprintText(
        tokens[1],
        mode,
        fingerprintHashBytes(tokens[0]),
    )) {
        return error.InvalidFingerprint;
    }
    return .{
        .hash_function = tokens[0],
        .fingerprint = tokens[1],
    };
}

fn fingerprintHashBytes(name: []const u8) ?usize {
    if (std.ascii.eqlIgnoreCase(name, "SHA-1")) return 20;
    if (std.ascii.eqlIgnoreCase(name, "SHA-224")) return 28;
    if (std.ascii.eqlIgnoreCase(name, "SHA-256")) return 32;
    if (std.ascii.eqlIgnoreCase(name, "SHA-384")) return 48;
    if (std.ascii.eqlIgnoreCase(name, "SHA-512")) return 64;
    if (std.ascii.eqlIgnoreCase(name, "MD5")) return 16;
    if (std.ascii.eqlIgnoreCase(name, "MD2")) return 16;
    return null;
}

fn isFingerprintText(
    text: []const u8,
    mode: Mode,
    expected_bytes: ?usize,
) bool {
    if (text.len == 0) return false;
    if (text[text.len - 1] == ':') return false;
    var index: usize = 0;
    var bytes: usize = 0;
    while (index < text.len) {
        if (index + 1 >= text.len) return false;
        const first_valid = if (mode == .strict)
            isUpperHexDigit(text[index])
        else
            isHexDigit(text[index]);
        const second_valid = if (mode == .strict)
            isUpperHexDigit(text[index + 1])
        else
            isHexDigit(text[index + 1]);
        if (!first_valid or !second_valid) {
            return false;
        }
        index += 2;
        bytes += 1;
        if (index == text.len) break;
        if (text[index] != ':') return false;
        index += 1;
    }
    if (expected_bytes) |expected| {
        if (bytes != expected) return false;
    }
    return bytes != 0;
}

fn parseSetupValue(value: []const u8) ValidationError!SetupRole {
    if (std.ascii.eqlIgnoreCase(value, "actpass")) return .actpass;
    if (std.ascii.eqlIgnoreCase(value, "active")) return .active;
    if (std.ascii.eqlIgnoreCase(value, "passive")) return .passive;
    if (std.ascii.eqlIgnoreCase(value, "holdconn")) return .holdconn;
    return error.InvalidSetup;
}

fn parseGroupValue(
    arena: std.mem.Allocator,
    mode: Mode,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)!GroupAttribute {
    const tokens = (try splitValueTokens(arena, value, mode)) orelse
        return error.InvalidGroup;
    if (!isToken(tokens[0])) return error.InvalidGroup;
    for (tokens[1..]) |tag| {
        if (!isToken(tag)) return error.InvalidGroup;
    }
    return .{
        .semantics = tokens[0],
        .tags = tokens[1..],
    };
}

fn parseRtcpFeedbackValue(
    mode: Mode,
    value: []const u8,
) ValidationError!RtcpFeedbackAttribute {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidRtcpFeedback;
    if (space == 0 or space + 1 >= value.len) return error.InvalidRtcpFeedback;
    const payload_text = value[0..space];
    const rest_raw = value[space + 1 ..];
    if (mode == .strict and rest_raw[0] == ' ') {
        return error.InvalidRtcpFeedback;
    }
    const feedback = std.mem.trimStart(u8, rest_raw, " ");
    if (feedback.len == 0) return error.InvalidRtcpFeedback;
    if (!isByteString(feedback)) return error.InvalidRtcpFeedback;
    const feedback_name_end = std.mem.indexOfScalar(u8, feedback, ' ') orelse
        feedback.len;
    const feedback_name = feedback[0..feedback_name_end];
    if (!isRtcpFeedbackId(feedback_name)) {
        return error.InvalidRtcpFeedback;
    }
    if (mode == .strict and feedback_name_end + 1 < feedback.len and
        feedback[feedback_name_end + 1] == ' ')
    {
        return error.InvalidRtcpFeedback;
    }
    if (equal(feedback_name, "trr-int")) {
        if (feedback_name_end >= feedback.len) {
            return error.InvalidRtcpFeedback;
        }
        if (!isDigits(feedback[feedback_name_end + 1 ..])) {
            return error.InvalidRtcpFeedback;
        }
    } else {
        if (feedback_name_end < feedback.len) {
            const parameters = feedback[feedback_name_end + 1 ..];
            if (mode == .strict and parameters.len == 0) {
                return error.InvalidRtcpFeedback;
            }
            if (!validateRtcpFeedbackParameters(mode, parameters)) {
                return error.InvalidRtcpFeedback;
            }
        }
    }
    var payload_type: ?u8 = null;
    if (!equal(payload_text, "*")) {
        if (!isDigits(payload_text)) return error.InvalidRtcpFeedback;
        const parsed = std.fmt.parseInt(u8, payload_text, 10) catch
            return error.InvalidRtcpFeedback;
        if (parsed > 127) return error.InvalidRtcpFeedback;
        payload_type = parsed;
    }
    return .{
        .payload_type = payload_type,
        .feedback = feedback,
    };
}

fn validateRtcpFeedbackParameters(
    mode: Mode,
    raw: []const u8,
) bool {
    var parameters = raw;
    if (mode == .lenient) {
        parameters = std.mem.trim(u8, parameters, " ");
    }
    if (parameters.len == 0) return true;
    const token_end = std.mem.indexOfScalar(u8, parameters, ' ') orelse
        parameters.len;
    if (!isToken(parameters[0..token_end])) return false;
    if (token_end == parameters.len) return true;
    const byte_string = parameters[token_end + 1 ..];
    return byte_string.len != 0 and isByteString(byte_string);
}

fn parseRidValue(
    mode: Mode,
    value: []const u8,
) ValidationError!RidAttribute {
    const first_space = std.mem.indexOfScalar(u8, value, ' ') orelse
        return error.InvalidRid;
    if (first_space == 0 or first_space + 1 >= value.len) {
        return error.InvalidRid;
    }
    const id = value[0..first_space];
    if (!isRidId(id)) return error.InvalidRid;
    var rest = value[first_space + 1 ..];
    if (mode == .strict and rest[0] == ' ') return error.InvalidRid;
    rest = std.mem.trimStart(u8, rest, " ");
    if (rest.len == 0) return error.InvalidRid;
    const second_space = std.mem.indexOfScalar(u8, rest, ' ');
    const direction_text = if (second_space) |index|
        rest[0..index]
    else
        rest;
    const direction: RidDirection = if (equal(direction_text, "send"))
        .send
    else if (equal(direction_text, "recv"))
        .recv
    else
        return error.InvalidRid;
    var restrictions: []const u8 = &.{};
    if (second_space) |index| {
        if (index + 1 >= rest.len) return error.InvalidRid;
        if (mode == .strict and rest[index + 1] == ' ') {
            return error.InvalidRid;
        }
        restrictions = std.mem.trimStart(u8, rest[index + 1 ..], " ");
        if (!isRidRestrictions(restrictions)) return error.InvalidRid;
    }
    return .{
        .id = id,
        .direction = direction,
        .restrictions = restrictions,
    };
}

fn parseSimulcastValue(
    arena: std.mem.Allocator,
    mode: Mode,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)!SimulcastAttribute {
    const tokens = (try splitValueTokens(arena, value, mode)) orelse
        return error.InvalidSimulcast;
    if (tokens.len != 2 and tokens.len != 4) {
        return error.InvalidSimulcast;
    }
    var send: []const SimulcastStream = &.{};
    var recv: []const SimulcastStream = &.{};
    var saw_send = false;
    var saw_recv = false;
    var seen_ids: std.ArrayListUnmanaged([]const u8) = .empty;
    var index: usize = 0;
    while (index < tokens.len) : (index += 2) {
        const direction = tokens[index];
        const streams = try parseSimulcastList(arena, tokens[index + 1]);
        for (streams) |stream| {
            for (stream.alternatives) |alternative| {
                for (seen_ids.items) |seen_id| {
                    if (std.mem.eql(u8, seen_id, alternative.id)) {
                        return error.InvalidSimulcast;
                    }
                }
                try seen_ids.append(arena, alternative.id);
            }
        }
        if (equal(direction, "send")) {
            if (saw_send) return error.InvalidSimulcast;
            saw_send = true;
            send = streams;
        } else if (equal(direction, "recv")) {
            if (saw_recv) return error.InvalidSimulcast;
            saw_recv = true;
            recv = streams;
        } else {
            return error.InvalidSimulcast;
        }
    }
    if (!saw_send and !saw_recv) return error.InvalidSimulcast;
    return .{ .send = send, .recv = recv };
}

fn parseSimulcastList(
    arena: std.mem.Allocator,
    value: []const u8,
) (ValidationError || std.mem.Allocator.Error)![]const SimulcastStream {
    var streams: std.ArrayListUnmanaged(SimulcastStream) = .empty;
    var stream_it = std.mem.splitScalar(u8, value, ';');
    while (stream_it.next()) |stream_text| {
        if (stream_text.len == 0) return error.InvalidSimulcast;
        var alternatives: std.ArrayListUnmanaged(SimulcastAlternative) = .empty;
        var alternative_it = std.mem.splitScalar(u8, stream_text, ',');
        while (alternative_it.next()) |alternative_text| {
            if (alternative_text.len == 0) {
                return error.InvalidSimulcast;
            }
            var paused = false;
            var id_text = alternative_text;
            if (id_text[0] == '~') {
                paused = true;
                id_text = id_text[1..];
            }
            if (!isRidId(id_text)) return error.InvalidSimulcast;
            try alternatives.append(arena, .{
                .id = id_text,
                .paused = paused,
            });
        }
        if (alternatives.items.len == 0) return error.InvalidSimulcast;
        try streams.append(arena, .{
            .alternatives = try arena.dupe(
                SimulcastAlternative,
                alternatives.items,
            ),
        });
    }
    if (streams.items.len == 0) return error.InvalidSimulcast;
    return try arena.dupe(SimulcastStream, streams.items);
}

fn isRidId(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isAsciiAlphanumeric(byte) and byte != '-' and byte != '_') {
            return false;
        }
    }
    return true;
}

fn isRidParameterName(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!isAsciiAlphanumeric(byte) and byte != '-') return false;
    }
    return true;
}

fn isIntegerRidParameter(name: []const u8) bool {
    return equal(name, "max-width") or equal(name, "max-height") or
        equal(name, "max-fps") or equal(name, "max-fs") or
        equal(name, "max-br") or equal(name, "max-pps");
}

fn isRidList(text: []const u8) bool {
    if (text.len == 0) return false;
    var ids = std.mem.splitScalar(u8, text, ',');
    while (ids.next()) |id| {
        if (!isRidId(id)) return false;
    }
    return true;
}

fn isFmtList(text: []const u8) bool {
    if (text.len == 0) return false;
    var formats = std.mem.splitScalar(u8, text, ',');
    while (formats.next()) |format| {
        if (!isToken(format)) return false;
    }
    return true;
}

fn isMaxBppParameterValue(text: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return false;
    if (dot == 0 or dot + 1 >= text.len) return false;
    const whole_text = text[0..dot];
    const fraction_text = text[dot + 1 ..];
    if (!isDigits(whole_text) or !isDigits(fraction_text)) return false;
    if (fraction_text.len > 4) return false;
    var whole: u32 = 0;
    for (whole_text) |byte| {
        whole = whole * 10 + (byte - '0');
        if (whole > 48) return false;
    }
    var fraction: u32 = 0;
    for (fraction_text) |byte| {
        fraction = fraction * 10 + (byte - '0');
    }
    var remaining = 4 - fraction_text.len;
    while (remaining > 0) : (remaining -= 1) {
        fraction *= 10;
    }
    if (whole == 48 and fraction != 0) return false;
    const scaled = whole * 10_000 + fraction;
    return scaled >= 1 and scaled <= 480_000;
}

fn isRidParameterValue(text: []const u8) bool {
    for (text) |byte| {
        if (byte < 0x20 or byte > 0x7e or byte == ';') return false;
    }
    return true;
}

fn isRidRestrictions(text: []const u8) bool {
    if (text.len == 0) return false;
    var params = std.mem.splitScalar(u8, text, ';');
    var param_index: usize = 0;
    while (params.next()) |param| {
        if (param.len == 0) return false;
        const equals = std.mem.indexOfScalar(u8, param, '=');
        const name = if (equals) |index| param[0..index] else param;
        if (!isRidParameterName(name)) return false;
        if (equal(name, "pt")) {
            if (equals == null or param_index != 0) return false;
            if (!isFmtList(param[equals.? + 1 ..])) return false;
            param_index += 1;
            continue;
        }
        if (equal(name, "depend")) {
            const index = equals orelse return false;
            if (!isRidList(param[index + 1 ..])) return false;
            param_index += 1;
            continue;
        }
        if (equals) |index| {
            const value = param[index + 1 ..];
            if (isIntegerRidParameter(name)) {
                if (!isDigits(value)) return false;
            } else if (equal(name, "max-bpp")) {
                if (!isMaxBppParameterValue(value)) return false;
            } else if (!isRidParameterValue(value)) {
                return false;
            }
        }
        param_index += 1;
    }
    return true;
}

fn splitValueTokens(
    arena: std.mem.Allocator,
    value: []const u8,
    mode: Mode,
) std.mem.Allocator.Error!?[]const []const u8 {
    if (value.len == 0) return null;
    if (mode == .strict) {
        var strict_it = std.mem.splitScalar(u8, value, ' ');
        while (strict_it.next()) |token| {
            if (token.len == 0) return null;
        }
    }
    var count: usize = 0;
    var counter = std.mem.tokenizeScalar(u8, value, ' ');
    while (counter.next()) |_| count += 1;
    if (count == 0) return null;
    const tokens = try arena.alloc([]const u8, count);
    var index: usize = 0;
    var iterator = std.mem.tokenizeScalar(u8, value, ' ');
    while (iterator.next()) |token| {
        tokens[index] = token;
        index += 1;
    }
    return tokens;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn isHexDigit(byte: u8) bool {
    return (byte >= '0' and byte <= '9') or
        (byte >= 'a' and byte <= 'f') or
        (byte >= 'A' and byte <= 'F');
}

fn isUpperHexDigit(byte: u8) bool {
    return (byte >= '0' and byte <= '9') or
        (byte >= 'A' and byte <= 'F');
}
