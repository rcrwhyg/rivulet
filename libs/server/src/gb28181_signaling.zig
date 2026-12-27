const std = @import("std");
const sip = @import("rivulet_sip");
const sip_endpoint = @import("sip_endpoint.zig");

pub const id_bytes: usize = 20;
const max_xml_name_bytes: usize = 64;
const max_xml_depth: usize = 8;
const max_entity_bytes: usize = 16;
const query_initial_delay_us: u64 = 100_000;
const query_retry_us: u64 = 5_000_000;

pub const CatalogStatus = enum {
    on,
    off,
    unknown,
};

pub const CatalogItem = struct {
    device_id: [id_bytes]u8,
    name: ?[]const u8 = null,
    manufacturer: ?[]const u8 = null,
    model: ?[]const u8 = null,
    owner: ?[]const u8 = null,
    civil_code: ?[]const u8 = null,
    address: ?[]const u8 = null,
    parent_id: ?[]const u8 = null,
    status: CatalogStatus = .unknown,
    longitude: ?[]const u8 = null,
    latitude: ?[]const u8 = null,
};

pub const DeviceInfo = struct {
    result: ?[]const u8 = null,
    device_name: ?[]const u8 = null,
    manufacturer: ?[]const u8 = null,
    model: ?[]const u8 = null,
    firmware: ?[]const u8 = null,
    channel: ?u32 = null,
};

pub const Device = struct {
    id: [id_bytes]u8,
    online: bool = true,
    last_seen_us: u64,
    last_keepalive_us: ?u64 = null,
    last_sn: ?u32 = null,
    keepalive_ok: bool = true,
    catalog: []CatalogItem = &.{},
    catalog_fetched_at_us: ?u64 = null,
    catalog_query_needed: bool = true,
    catalog_next_query_us: ?u64 = null,
    catalog_query_attempts: u32 = 0,
    device_info: ?DeviceInfo = null,
    info_fetched_at_us: ?u64 = null,
    device_info_query_needed: bool = true,
    device_info_next_query_us: ?u64 = null,
    device_info_query_attempts: u32 = 0,
};

pub const Stats = struct {
    devices: usize = 0,
    online_devices: usize = 0,
    catalog_items: usize = 0,
    keepalives_received: u64 = 0,
    catalog_responses_received: u64 = 0,
    device_info_responses_received: u64 = 0,
    catalog_queries_sent: u64 = 0,
    device_info_queries_sent: u64 = 0,
    rejected_messages: u64 = 0,
    offline_transitions: u64 = 0,
};

pub const Config = struct {
    platform_id: []const u8,
    domain: []const u8,
    keepalive_timeout_us: u64 = 180_000_000,
    maximum_devices: usize = 1_024,
    maximum_catalog_items_per_device: usize = 512,
    maximum_field_bytes: usize = 256,
};

pub const ParseLimits = struct {
    maximum_catalog_items: usize = 512,
    maximum_field_bytes: usize = 256,
};

pub const Keepalive = struct {
    sn: u32,
    device_id: []const u8,
    status_ok: bool,
};

pub const Query = struct {
    sn: u32,
    device_id: []const u8,
};

pub const CatalogResponse = struct {
    sn: u32,
    device_id: []const u8,
    sum_num: u32,
    items: []const CatalogItem,
};

pub const DeviceInfoResponse = struct {
    sn: u32,
    device_id: []const u8,
    result: ?[]const u8 = null,
    device_name: ?[]const u8 = null,
    manufacturer: ?[]const u8 = null,
    model: ?[]const u8 = null,
    firmware: ?[]const u8 = null,
    channel: ?u32 = null,
};

pub const Message = union(enum) {
    keepalive: Keepalive,
    catalog_query: Query,
    device_info_query: Query,
    catalog_response: CatalogResponse,
    device_info_response: DeviceInfoResponse,
};

pub const ParsedMessage = struct {
    arena: std.heap.ArenaAllocator,
    message: Message,

    pub fn deinit(self: *ParsedMessage) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const QueryKind = enum {
    catalog,
    device_info,
};

pub const PendingQuery = struct {
    device_id: [id_bytes]u8,
    kind: QueryKind,
    sn: u32,
};

pub const Error = error{
    InvalidXml,
    MissingField,
    InvalidField,
    DuplicateField,
    UnsupportedCommand,
    TooManyCatalogItems,
    TooManyDevices,
    InvalidContentType,
    NotRegistered,
    IdentityMismatch,
    OutOfMemory,
};

const StartTag = struct {
    name: []const u8,
    attrs: []const u8,
    self_closing: bool,
};

const XmlToken = union(enum) {
    start: StartTag,
    end: []const u8,
    text: []const u8,
};

const XmlReader = struct {
    input: []const u8,
    position: usize = 0,
    limits: ParseLimits,

    fn parseProlog(self: *XmlReader) Error!void {
        if (std.mem.startsWith(u8, self.input[self.position..], "\xef\xbb\xbf")) {
            self.position += 3;
        }
        self.skipWhitespace();
        while (std.mem.startsWith(
            u8,
            self.input[self.position..],
            "<?",
        )) {
            const end = std.mem.indexOfPos(
                u8,
                self.input,
                self.position + 2,
                "?>",
            ) orelse return error.InvalidXml;
            if (end + 2 - self.position > 256) return error.InvalidXml;
            self.position = end + 2;
            self.skipWhitespace();
        }
        if (std.mem.startsWith(
            u8,
            self.input[self.position..],
            "<!",
        )) {
            return error.InvalidXml;
        }
    }

    fn next(self: *XmlReader) Error!?XmlToken {
        if (self.position >= self.input.len) return null;
        if (self.input[self.position] != '<') {
            const start = self.position;
            self.position = std.mem.indexOfScalarPos(
                u8,
                self.input,
                self.position,
                '<',
            ) orelse self.input.len;
            return .{ .text = self.input[start..self.position] };
        }
        if (std.mem.startsWith(
            u8,
            self.input[self.position..],
            "</",
        )) {
            self.position += 2;
            const name = try self.parseName();
            self.skipWhitespace();
            if (self.position >= self.input.len or
                self.input[self.position] != '>')
            {
                return error.InvalidXml;
            }
            self.position += 1;
            return .{ .end = name };
        }
        if (std.mem.startsWith(
            u8,
            self.input[self.position..],
            "<?",
        ) or std.mem.startsWith(
            u8,
            self.input[self.position..],
            "<!",
        )) {
            return error.InvalidXml;
        }
        self.position += 1;
        const name = try self.parseName();
        if (self.position < self.input.len) {
            const delimiter = self.input[self.position];
            if (delimiter != '>' and delimiter != '/' and
                !isXmlWhitespace(delimiter))
            {
                return error.InvalidXml;
            }
        }
        const attributes_start = self.position;
        var quote: u8 = 0;
        while (self.position < self.input.len) : (self.position += 1) {
            const character = self.input[self.position];
            if (quote != 0) {
                if (character == quote) quote = 0;
                continue;
            }
            if (character == '"' or character == '\'') {
                quote = character;
            } else if (character == '<') {
                return error.InvalidXml;
            } else if (character == '>') {
                break;
            }
        }
        if (self.position >= self.input.len or quote != 0) {
            return error.InvalidXml;
        }
        var attrs = std.mem.trim(
            u8,
            self.input[attributes_start..self.position],
            " \t\r\n",
        );
        self.position += 1;
        var self_closing = false;
        if (attrs.len != 0 and attrs[attrs.len - 1] == '/') {
            self_closing = true;
            attrs = std.mem.trim(
                u8,
                attrs[0 .. attrs.len - 1],
                " \t\r\n",
            );
        }
        return .{ .start = .{
            .name = name,
            .attrs = attrs,
            .self_closing = self_closing,
        } };
    }

    fn skipWhitespace(self: *XmlReader) void {
        while (self.position < self.input.len and
            isXmlWhitespace(self.input[self.position]))
        {
            self.position += 1;
        }
    }

    fn parseName(self: *XmlReader) Error![]const u8 {
        return parseXmlName(self.input, &self.position);
    }
};

fn parseXmlName(text: []const u8, position: *usize) Error![]const u8 {
    const start = position.*;
    if (position.* >= text.len) return error.InvalidXml;
    const first = text[position.*];
    if (!std.ascii.isAlphabetic(first) and first != '_') {
        return error.InvalidXml;
    }
    position.* += 1;
    while (position.* < text.len) {
        const character = text[position.*];
        if (std.ascii.isAlphanumeric(character) or character == '_' or
            character == '-' or character == '.' or character == ':')
        {
            position.* += 1;
            continue;
        }
        break;
    }
    if (position.* - start > max_xml_name_bytes) return error.InvalidXml;
    return text[start..position.*];
}

fn readLeaf(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    start: StartTag,
    maximum_field_bytes: usize,
) Error![]const u8 {
    if (start.self_closing) return "";
    var content: ?[]const u8 = null;
    while (reader.next() catch return error.InvalidXml) |token| {
        switch (token) {
            .text => |text| {
                if (isWhitespace(text)) continue;
                if (content != null) return error.InvalidXml;
                content = text;
            },
            .end => |name| {
                if (!std.mem.eql(u8, name, start.name)) {
                    return error.InvalidXml;
                }
                const raw = content orelse "";
                return decodeXmlText(arena, raw, maximum_field_bytes);
            },
            .start => return error.InvalidXml,
        }
    }
    return error.InvalidXml;
}

fn skipElement(reader: *XmlReader, start: StartTag) Error!void {
    if (start.self_closing) return;
    var stack: [max_xml_depth][]const u8 = undefined;
    stack[0] = start.name;
    var depth: usize = 1;
    while (reader.next() catch return error.InvalidXml) |token| {
        switch (token) {
            .start => |child| {
                if (child.self_closing) continue;
                if (depth >= max_xml_depth) return error.InvalidXml;
                stack[depth] = child.name;
                depth += 1;
            },
            .end => |name| {
                if (depth == 0 or
                    !std.mem.eql(u8, name, stack[depth - 1]))
                {
                    return error.InvalidXml;
                }
                depth -= 1;
                if (depth == 0) return;
            },
            .text => {},
        }
    }
    return error.InvalidXml;
}

fn decodeXmlText(
    arena: std.mem.Allocator,
    raw: []const u8,
    maximum_bytes: usize,
) Error![]const u8 {
    const text = std.mem.trim(u8, raw, " \t\r\n");
    if (text.len > maximum_bytes * 6) return error.InvalidField;
    var output: std.ArrayListUnmanaged(u8) = .empty;
    var index: usize = 0;
    while (index < text.len) {
        const character = text[index];
        if (character == '&') {
            const end = std.mem.indexOfScalarPos(
                u8,
                text,
                index + 1,
                ';',
            ) orelse return error.InvalidXml;
            if (end - index - 1 == 0 or
                end - index - 1 > max_entity_bytes)
            {
                return error.InvalidXml;
            }
            const encoded = try decodeEntity(text[index + 1 .. end]);
            try output.appendSlice(arena, encoded.slice());
            index = end + 1;
        } else {
            if (character == 0 or
                (character < 0x20 and !isXmlWhitespace(character)))
            {
                return error.InvalidXml;
            }
            try output.append(arena, character);
            index += 1;
        }
        if (output.items.len > maximum_bytes) return error.InvalidField;
    }
    return output.toOwnedSlice(arena);
}

const EntityBytes = struct {
    bytes: [4]u8 = undefined,
    len: u8 = 0,

    fn slice(self: *const EntityBytes) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn decodeEntity(entity: []const u8) Error!EntityBytes {
    if (std.mem.eql(u8, entity, "amp")) return singleEntity('&');
    if (std.mem.eql(u8, entity, "lt")) return singleEntity('<');
    if (std.mem.eql(u8, entity, "gt")) return singleEntity('>');
    if (std.mem.eql(u8, entity, "quot")) return singleEntity('"');
    if (std.mem.eql(u8, entity, "apos")) return singleEntity('\'');
    if (entity[0] != '#') return error.InvalidXml;
    var code: u32 = undefined;
    if (entity.len > 1 and (entity[1] == 'x' or entity[1] == 'X')) {
        if (entity.len < 3 or entity.len > 8) return error.InvalidXml;
        code = std.fmt.parseInt(u32, entity[2..], 16) catch
            return error.InvalidXml;
    } else {
        if (entity.len < 2 or entity.len > 8) return error.InvalidXml;
        code = std.fmt.parseInt(u32, entity[1..], 10) catch
            return error.InvalidXml;
    }
    if (code > 0x10ffff or (code >= 0xd800 and code <= 0xdfff)) {
        return error.InvalidXml;
    }
    var output = EntityBytes{};
    output.len = std.unicode.utf8Encode(@intCast(code), &output.bytes) catch
        return error.InvalidXml;
    return output;
}

fn singleEntity(character: u8) EntityBytes {
    var result = EntityBytes{};
    result.bytes[0] = character;
    result.len = 1;
    return result;
}

fn readAttribute(
    attrs: []const u8,
    wanted: []const u8,
) Error!?[]const u8 {
    var position: usize = 0;
    var result: ?[]const u8 = null;
    while (position < attrs.len) {
        while (position < attrs.len and isXmlWhitespace(attrs[position])) {
            position += 1;
        }
        if (position >= attrs.len) break;
        const name = try parseXmlName(attrs, &position);
        while (position < attrs.len and isXmlWhitespace(attrs[position])) {
            position += 1;
        }
        if (position >= attrs.len or attrs[position] != '=') {
            return error.InvalidXml;
        }
        position += 1;
        while (position < attrs.len and isXmlWhitespace(attrs[position])) {
            position += 1;
        }
        if (position >= attrs.len or
            (attrs[position] != '"' and attrs[position] != '\''))
        {
            return error.InvalidXml;
        }
        const quote = attrs[position];
        position += 1;
        const value_start = position;
        while (position < attrs.len and attrs[position] != quote) {
            position += 1;
        }
        if (position >= attrs.len) return error.InvalidXml;
        const value = attrs[value_start..position];
        position += 1;
        if (std.mem.eql(u8, name, wanted)) {
            if (result != null) return error.DuplicateField;
            result = value;
        }
    }
    return result;
}

fn setOptional(
    target: *?[]const u8,
    seen: *bool,
    value: []const u8,
) Error!void {
    if (seen.*) return error.DuplicateField;
    seen.* = true;
    target.* = value;
}

fn parseU32Field(text: []const u8) Error!u32 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len == 0 or trimmed.len > 10) return error.InvalidField;
    for (trimmed) |character| {
        if (!std.ascii.isDigit(character)) return error.InvalidField;
    }
    return std.fmt.parseInt(u32, trimmed, 10) catch
        return error.InvalidField;
}

fn parseIdField(text: []const u8) Error![id_bytes]u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (!isTwentyDigits(trimmed)) return error.InvalidField;
    var result: [id_bytes]u8 = undefined;
    @memcpy(&result, trimmed);
    return result;
}

fn parseCatalogStatus(text: []const u8) CatalogStatus {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(trimmed, "ON")) return .on;
    if (std.ascii.eqlIgnoreCase(trimmed, "OFF")) return .off;
    return .unknown;
}

pub fn parseMessage(
    allocator: std.mem.Allocator,
    body: []const u8,
    limits: ParseLimits,
) Error!ParsedMessage {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const arena_allocator = arena.allocator();
    var reader: XmlReader = .{ .input = body, .limits = limits };
    try reader.parseProlog();
    const first = (try reader.next()) orelse return error.InvalidXml;
    const root = switch (first) {
        .start => |value| value,
        else => return error.InvalidXml,
    };
    if (root.self_closing) return error.InvalidXml;
    const message: Message = if (std.mem.eql(u8, root.name, "Notify"))
        try parseNotify(&reader, arena_allocator, limits)
    else if (std.mem.eql(u8, root.name, "Query"))
        try parseQuery(&reader, arena_allocator, limits)
    else if (std.mem.eql(u8, root.name, "Response"))
        try parseResponse(&reader, arena_allocator, limits)
    else
        return error.UnsupportedCommand;
    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            else => return error.InvalidXml,
        }
    }
    return .{ .arena = arena, .message = message };
}

fn parseNotify(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    limits: ParseLimits,
) Error!Message {
    var cmd_type: ?[]const u8 = null;
    var sn_text: ?[]const u8 = null;
    var device_id: ?[]const u8 = null;
    var status_text: ?[]const u8 = null;
    var seen_sn = false;
    var seen_device = false;
    var seen_status = false;
    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            .end => |name| {
                if (!std.mem.eql(u8, name, "Notify")) {
                    return error.InvalidXml;
                }
                break;
            },
            .start => |child| {
                if (std.mem.eql(u8, child.name, "CmdType")) {
                    if (cmd_type != null) return error.DuplicateField;
                    cmd_type = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "SN")) {
                    if (seen_sn) return error.DuplicateField;
                    seen_sn = true;
                    sn_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "DeviceID")) {
                    if (seen_device) return error.DuplicateField;
                    seen_device = true;
                    device_id = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "Status")) {
                    if (seen_status) return error.DuplicateField;
                    seen_status = true;
                    status_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else {
                    try skipElement(reader, child);
                }
            },
        }
    }
    const cmd = cmd_type orelse return error.MissingField;
    if (!std.mem.eql(u8, cmd, "Keepalive")) return error.UnsupportedCommand;
    const sn = try parseU32Field(sn_text orelse return error.MissingField);
    const device = device_id orelse return error.MissingField;
    _ = try parseIdField(device);
    const status_ok = if (status_text) |text|
        std.ascii.eqlIgnoreCase(
            std.mem.trim(u8, text, " \t\r\n"),
            "OK",
        )
    else
        true;
    return .{ .keepalive = .{
        .sn = sn,
        .device_id = device,
        .status_ok = status_ok,
    } };
}

fn parseQuery(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    limits: ParseLimits,
) Error!Message {
    var cmd_type: ?[]const u8 = null;
    var sn_text: ?[]const u8 = null;
    var device_id: ?[]const u8 = null;
    var seen_sn = false;
    var seen_device = false;
    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            .end => |name| {
                if (!std.mem.eql(u8, name, "Query")) {
                    return error.InvalidXml;
                }
                break;
            },
            .start => |child| {
                if (std.mem.eql(u8, child.name, "CmdType")) {
                    if (cmd_type != null) return error.DuplicateField;
                    cmd_type = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "SN")) {
                    if (seen_sn) return error.DuplicateField;
                    seen_sn = true;
                    sn_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "DeviceID")) {
                    if (seen_device) return error.DuplicateField;
                    seen_device = true;
                    device_id = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else {
                    try skipElement(reader, child);
                }
            },
        }
    }
    const cmd = cmd_type orelse return error.MissingField;
    const sn = try parseU32Field(sn_text orelse return error.MissingField);
    const device = device_id orelse return error.MissingField;
    _ = try parseIdField(device);
    const query: Query = .{ .sn = sn, .device_id = device };
    if (std.mem.eql(u8, cmd, "Catalog")) return .{ .catalog_query = query };
    if (std.mem.eql(u8, cmd, "DeviceInfo")) {
        return .{ .device_info_query = query };
    }
    return error.UnsupportedCommand;
}

fn parseResponse(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    limits: ParseLimits,
) Error!Message {
    var cmd_type: ?[]const u8 = null;
    var sn_text: ?[]const u8 = null;
    var device_id: ?[]const u8 = null;
    var sum_num_text: ?[]const u8 = null;
    var result: ?[]const u8 = null;
    var device_name: ?[]const u8 = null;
    var manufacturer: ?[]const u8 = null;
    var model: ?[]const u8 = null;
    var firmware: ?[]const u8 = null;
    var channel_text: ?[]const u8 = null;
    var seen_sn = false;
    var seen_device = false;
    var seen_sum = false;
    var seen_result = false;
    var seen_name = false;
    var seen_manufacturer = false;
    var seen_model = false;
    var seen_firmware = false;
    var seen_channel = false;
    var catalog_items: std.ArrayListUnmanaged(CatalogItem) = .empty;
    var list_num: ?u32 = null;

    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            .end => |name| {
                if (!std.mem.eql(u8, name, "Response")) {
                    return error.InvalidXml;
                }
                break;
            },
            .start => |child| {
                if (std.mem.eql(u8, child.name, "CmdType")) {
                    if (cmd_type != null) return error.DuplicateField;
                    cmd_type = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "SN")) {
                    if (seen_sn) return error.DuplicateField;
                    seen_sn = true;
                    sn_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "DeviceID")) {
                    if (seen_device) return error.DuplicateField;
                    seen_device = true;
                    device_id = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "SumNum")) {
                    if (seen_sum) return error.DuplicateField;
                    seen_sum = true;
                    sum_num_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else if (std.mem.eql(u8, child.name, "DeviceList")) {
                    if (list_num != null) return error.DuplicateField;
                    list_num = try parseDeviceList(
                        reader,
                        arena,
                        child,
                        limits,
                        &catalog_items,
                    );
                } else if (std.mem.eql(u8, child.name, "Result")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try setOptional(&result, &seen_result, value);
                } else if (std.mem.eql(u8, child.name, "DeviceName")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try setOptional(&device_name, &seen_name, value);
                } else if (std.mem.eql(u8, child.name, "Manufacturer")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try setOptional(
                        &manufacturer,
                        &seen_manufacturer,
                        value,
                    );
                } else if (std.mem.eql(u8, child.name, "Model")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try setOptional(&model, &seen_model, value);
                } else if (std.mem.eql(u8, child.name, "Firmware")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try setOptional(&firmware, &seen_firmware, value);
                } else if (std.mem.eql(u8, child.name, "Channel")) {
                    if (seen_channel) return error.DuplicateField;
                    seen_channel = true;
                    channel_text = try readLeaf(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                } else {
                    try skipElement(reader, child);
                }
            },
        }
    }
    const command = cmd_type orelse return error.MissingField;
    const sn = try parseU32Field(sn_text orelse return error.MissingField);
    const device = device_id orelse return error.MissingField;
    _ = try parseIdField(device);
    if (std.mem.eql(u8, command, "Catalog")) {
        const sum_num = try parseU32Field(
            sum_num_text orelse return error.MissingField,
        );
        const num = list_num orelse return error.MissingField;
        if (num != catalog_items.items.len or
            sum_num != catalog_items.items.len)
        {
            return error.InvalidField;
        }
        return .{ .catalog_response = .{
            .sn = sn,
            .device_id = device,
            .sum_num = sum_num,
            .items = try catalog_items.toOwnedSlice(arena),
        } };
    }
    if (std.mem.eql(u8, command, "DeviceInfo")) {
        const channel = if (channel_text) |text|
            if (std.mem.trim(u8, text, " \t\r\n").len == 0)
                null
            else
                try parseU32Field(text)
        else
            null;
        return .{ .device_info_response = .{
            .sn = sn,
            .device_id = device,
            .result = result,
            .device_name = device_name,
            .manufacturer = manufacturer,
            .model = model,
            .firmware = firmware,
            .channel = channel,
        } };
    }
    return error.UnsupportedCommand;
}

fn parseDeviceList(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    start: StartTag,
    limits: ParseLimits,
    items: *std.ArrayListUnmanaged(CatalogItem),
) Error!u32 {
    const num_text = (try readAttribute(start.attrs, "Num")) orelse
        return error.MissingField;
    const num = try parseU32Field(num_text);
    if (start.self_closing) return num;
    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            .end => |name| {
                if (!std.mem.eql(u8, name, "DeviceList")) {
                    return error.InvalidXml;
                }
                return num;
            },
            .start => |child| {
                if (std.mem.eql(u8, child.name, "Item")) {
                    if (items.items.len >= limits.maximum_catalog_items) {
                        return error.TooManyCatalogItems;
                    }
                    const item = try parseCatalogItem(
                        reader,
                        arena,
                        child,
                        limits.maximum_field_bytes,
                    );
                    try items.append(arena, item);
                } else {
                    try skipElement(reader, child);
                }
            },
        }
    }
    return error.InvalidXml;
}

fn parseCatalogItem(
    reader: *XmlReader,
    arena: std.mem.Allocator,
    start: StartTag,
    maximum_field_bytes: usize,
) Error!CatalogItem {
    if (start.self_closing) return error.MissingField;
    var item: CatalogItem = .{ .device_id = undefined };
    var has_device_id = false;
    var seen_name = false;
    var seen_manufacturer = false;
    var seen_model = false;
    var seen_owner = false;
    var seen_civil = false;
    var seen_address = false;
    var seen_parent = false;
    var seen_status = false;
    var seen_longitude = false;
    var seen_latitude = false;

    while (try reader.next()) |token| {
        switch (token) {
            .text => |text| if (!isWhitespace(text)) return error.InvalidXml,
            .end => |name| {
                if (!std.mem.eql(u8, name, "Item")) {
                    return error.InvalidXml;
                }
                if (!has_device_id) return error.MissingField;
                return item;
            },
            .start => |child| {
                if (std.mem.eql(u8, child.name, "DeviceID")) {
                    if (has_device_id) return error.DuplicateField;
                    has_device_id = true;
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    item.device_id = try parseIdField(value);
                } else if (std.mem.eql(u8, child.name, "Name")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.name, &seen_name, value);
                } else if (std.mem.eql(u8, child.name, "Manufacturer")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(
                        &item.manufacturer,
                        &seen_manufacturer,
                        value,
                    );
                } else if (std.mem.eql(u8, child.name, "Model")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.model, &seen_model, value);
                } else if (std.mem.eql(u8, child.name, "Owner")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.owner, &seen_owner, value);
                } else if (std.mem.eql(u8, child.name, "CivilCode")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.civil_code, &seen_civil, value);
                } else if (std.mem.eql(u8, child.name, "Address")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.address, &seen_address, value);
                } else if (std.mem.eql(u8, child.name, "ParentID")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.parent_id, &seen_parent, value);
                } else if (std.mem.eql(u8, child.name, "Status")) {
                    if (seen_status) return error.DuplicateField;
                    seen_status = true;
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    item.status = parseCatalogStatus(value);
                } else if (std.mem.eql(u8, child.name, "Longitude")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.longitude, &seen_longitude, value);
                } else if (std.mem.eql(u8, child.name, "Latitude")) {
                    const value = try readLeaf(
                        reader,
                        arena,
                        child,
                        maximum_field_bytes,
                    );
                    try setOptional(&item.latitude, &seen_latitude, value);
                } else {
                    try skipElement(reader, child);
                }
            },
        }
    }
    return error.InvalidXml;
}

pub fn buildCatalogQuery(
    allocator: std.mem.Allocator,
    device_id: []const u8,
    sn: u32,
) ![]u8 {
    if (!isTwentyDigits(device_id)) return error.InvalidField;
    return renderQuery(allocator, "Catalog", device_id, sn);
}

pub fn buildDeviceInfoQuery(
    allocator: std.mem.Allocator,
    device_id: []const u8,
    sn: u32,
) ![]u8 {
    if (!isTwentyDigits(device_id)) return error.InvalidField;
    return renderQuery(allocator, "DeviceInfo", device_id, sn);
}

fn renderQuery(
    allocator: std.mem.Allocator,
    cmd_type: []const u8,
    device_id: []const u8,
    sn: u32,
) ![]u8 {
    return allocator.print(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n" ++
            "<Query>\r\n" ++
            "<CmdType>{s}</CmdType>\r\n" ++
            "<SN>{d}</SN>\r\n" ++
            "<DeviceID>{s}</DeviceID>\r\n" ++
            "</Query>\r\n",
        .{ cmd_type, sn, device_id },
    );
}

pub const Gb28181Signaling = struct {
    allocator: std.mem.Allocator,
    platform_id: [id_bytes]u8,
    domain: []u8,
    keepalive_timeout_us: u64,
    maximum_devices: usize,
    maximum_catalog_items_per_device: usize,
    maximum_field_bytes: usize,
    devices: std.ArrayListUnmanaged(Device) = .empty,
    next_query_sn: u32 = 1,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) !Gb28181Signaling {
        if (!isTwentyDigits(config.platform_id)) return error.InvalidField;
        if (config.domain.len == 0 or config.domain.len > 255 or
            config.keepalive_timeout_us == 0 or
            config.maximum_devices == 0 or
            config.maximum_devices > 65_536 or
            config.maximum_catalog_items_per_device == 0 or
            config.maximum_catalog_items_per_device > 8_192 or
            config.maximum_field_bytes < 16 or
            config.maximum_field_bytes > 1_024)
        {
            return error.InvalidField;
        }
        const platform_id = try parseIdField(config.platform_id);
        const domain = try allocator.dupe(u8, config.domain);
        return .{
            .allocator = allocator,
            .platform_id = platform_id,
            .domain = domain,
            .keepalive_timeout_us = config.keepalive_timeout_us,
            .maximum_devices = config.maximum_devices,
            .maximum_catalog_items_per_device = config.maximum_catalog_items_per_device,
            .maximum_field_bytes = config.maximum_field_bytes,
        };
    }

    pub fn deinit(self: *Gb28181Signaling) void {
        for (self.devices.items) |*device| {
            freeDevice(self.allocator, device);
        }
        self.devices.deinit(self.allocator);
        self.allocator.free(self.domain);
        self.* = undefined;
    }

    pub fn handleSipMessage(
        self: *Gb28181Signaling,
        context: *const sip_endpoint.MessageContext,
    ) sip_endpoint.MessageDecision {
        const from_value = context.request.header("From") orelse
            return self.reject(.forbidden);
        const to_value = context.request.header("To") orelse
            return self.reject(.forbidden);
        const from_uri = parseAddressHeader(from_value) catch
            return self.reject(.forbidden);
        const to_uri = parseAddressHeader(to_value) catch
            return self.reject(.forbidden);
        if (from_uri.scheme != .sip or to_uri.scheme != .sip or
            !std.ascii.eqlIgnoreCase(from_uri.host, self.domain) or
            !std.ascii.eqlIgnoreCase(to_uri.host, self.domain) or
            from_uri.user == null or to_uri.user == null)
        {
            return self.reject(.forbidden);
        }
        return self.handleIncoming(
            context.authenticated_user,
            context.registered,
            from_uri.user.?,
            to_uri.user.?,
            context.content_type,
            context.body,
            context.now_us,
        );
    }

    pub fn handleIncoming(
        self: *Gb28181Signaling,
        authenticated_user: []const u8,
        registered: bool,
        from_user: []const u8,
        to_user: []const u8,
        content_type: ?[]const u8,
        body: []const u8,
        now_us: u64,
    ) sip_endpoint.MessageDecision {
        if (!isManScDpContentType(content_type)) {
            return self.reject(.unsupported_media_type);
        }
        if (!registered or !isTwentyDigits(authenticated_user) or
            !std.mem.eql(u8, authenticated_user, from_user) or
            !std.mem.eql(u8, to_user, &self.platform_id))
        {
            return self.reject(.forbidden);
        }
        var parsed = parseMessage(
            self.allocator,
            body,
            .{
                .maximum_catalog_items = self.maximum_catalog_items_per_device,
                .maximum_field_bytes = self.maximum_field_bytes,
            },
        ) catch |err| return self.parseReject(err);
        defer parsed.deinit();

        switch (parsed.message) {
            .keepalive => |keepalive| {
                if (!std.mem.eql(
                    u8,
                    keepalive.device_id,
                    authenticated_user,
                )) {
                    return self.reject(.bad_request);
                }
                const device_id = parseIdField(keepalive.device_id) catch
                    return self.reject(.bad_request);
                self.applyKeepalive(
                    device_id,
                    keepalive.sn,
                    keepalive.status_ok,
                    now_us,
                ) catch |err| return self.parseReject(err);
                self.stats_state.keepalives_received += 1;
                return .accept;
            },
            .catalog_response => |response| {
                if (!std.mem.eql(
                    u8,
                    response.device_id,
                    authenticated_user,
                )) {
                    return self.reject(.bad_request);
                }
                const device_id = parseIdField(response.device_id) catch
                    return self.reject(.bad_request);
                self.applyCatalog(
                    device_id,
                    response.sn,
                    response.items,
                    now_us,
                ) catch |err| return self.parseReject(err);
                self.stats_state.catalog_responses_received += 1;
                return .accept;
            },
            .device_info_response => |response| {
                if (!std.mem.eql(
                    u8,
                    response.device_id,
                    authenticated_user,
                )) {
                    return self.reject(.bad_request);
                }
                const device_id = parseIdField(response.device_id) catch
                    return self.reject(.bad_request);
                self.applyDeviceInfo(
                    device_id,
                    response.sn,
                    response,
                    now_us,
                ) catch |err| return self.parseReject(err);
                self.stats_state.device_info_responses_received += 1;
                return .accept;
            },
            .catalog_query, .device_info_query => {
                return self.reject(.bad_request);
            },
        }
    }

    pub fn poll(self: *Gb28181Signaling, now_us: u64) void {
        for (self.devices.items) |*device| {
            if (!device.online) continue;
            const deadline = saturatingAdd(
                device.last_seen_us,
                self.keepalive_timeout_us,
            );
            if (now_us >= deadline) {
                device.online = false;
                self.stats_state.offline_transitions += 1;
            }
        }
    }

    pub fn nextTimerDeadlineUs(self: *const Gb28181Signaling) ?u64 {
        var earliest: ?u64 = null;
        for (self.devices.items) |device| {
            if (!device.online) continue;
            const deadline = saturatingAdd(
                device.last_seen_us,
                self.keepalive_timeout_us,
            );
            considerDeadline(&earliest, deadline);
            if (device.catalog_query_needed) {
                considerDeadline(
                    &earliest,
                    device.catalog_next_query_us orelse 0,
                );
            } else if (device.device_info_query_needed) {
                considerDeadline(
                    &earliest,
                    device.device_info_next_query_us orelse 0,
                );
            }
        }
        return earliest;
    }

    pub fn pendingQuery(
        self: *const Gb28181Signaling,
        now_us: u64,
    ) ?PendingQuery {
        for (self.devices.items) |device| {
            if (!device.online) continue;
            if (device.catalog_query_needed and
                (device.catalog_next_query_us == null or
                    now_us >= device.catalog_next_query_us.?))
            {
                return .{
                    .device_id = device.id,
                    .kind = .catalog,
                    .sn = self.next_query_sn,
                };
            }
            if (!device.catalog_query_needed and
                device.device_info_query_needed and
                (device.device_info_next_query_us == null or
                    now_us >= device.device_info_next_query_us.?))
            {
                return .{
                    .device_id = device.id,
                    .kind = .device_info,
                    .sn = self.next_query_sn,
                };
            }
        }
        return null;
    }

    pub fn markQuerySent(
        self: *Gb28181Signaling,
        query: PendingQuery,
        now_us: u64,
    ) void {
        const index = self.findDeviceIndex(query.device_id) orelse return;
        const device = &self.devices.items[index];
        switch (query.kind) {
            .catalog => {
                device.catalog_next_query_us = saturatingAdd(
                    now_us,
                    query_retry_us,
                );
                device.catalog_query_attempts +%= 1;
                self.stats_state.catalog_queries_sent += 1;
            },
            .device_info => {
                device.device_info_next_query_us = saturatingAdd(
                    now_us,
                    query_retry_us,
                );
                device.device_info_query_attempts +%= 1;
                self.stats_state.device_info_queries_sent += 1;
            },
        }
        self.next_query_sn +%= 1;
        if (self.next_query_sn == 0) self.next_query_sn = 1;
    }

    pub fn requestCatalog(
        self: *Gb28181Signaling,
        device_id: []const u8,
    ) bool {
        const parsed = parseIdField(device_id) catch return false;
        const index = self.findDeviceIndex(parsed) orelse return false;
        const device = &self.devices.items[index];
        device.catalog_query_needed = true;
        device.catalog_next_query_us = null;
        return true;
    }

    pub fn requestDeviceInfo(
        self: *Gb28181Signaling,
        device_id: []const u8,
    ) bool {
        const parsed = parseIdField(device_id) catch return false;
        const index = self.findDeviceIndex(parsed) orelse return false;
        const device = &self.devices.items[index];
        device.device_info_query_needed = true;
        device.device_info_next_query_us = null;
        return true;
    }

    pub fn platformId(self: *const Gb28181Signaling) []const u8 {
        return &self.platform_id;
    }

    pub fn deviceById(
        self: *const Gb28181Signaling,
        id: []const u8,
    ) ?*const Device {
        if (!isTwentyDigits(id)) return null;
        for (self.devices.items) |*candidate| {
            if (std.mem.eql(u8, &candidate.id, id)) return candidate;
        }
        return null;
    }

    pub fn stats(self: *const Gb28181Signaling) Stats {
        var result = self.stats_state;
        result.devices = self.devices.items.len;
        for (self.devices.items) |device| {
            if (device.online) result.online_devices += 1;
            result.catalog_items += device.catalog.len;
        }
        return result;
    }

    fn reject(
        self: *Gb28181Signaling,
        decision: sip_endpoint.MessageDecision,
    ) sip_endpoint.MessageDecision {
        self.stats_state.rejected_messages += 1;
        return decision;
    }

    fn parseReject(
        self: *Gb28181Signaling,
        err: Error,
    ) sip_endpoint.MessageDecision {
        return self.reject(switch (err) {
            error.OutOfMemory, error.TooManyDevices => .service_unavailable,
            error.TooManyCatalogItems => .bad_request,
            else => .bad_request,
        });
    }

    fn applyKeepalive(
        self: *Gb28181Signaling,
        device_id: [id_bytes]u8,
        sn: u32,
        status_ok: bool,
        now_us: u64,
    ) Error!void {
        const existing = self.findDeviceIndex(device_id);
        if (existing == null and
            self.devices.items.len >= self.maximum_devices)
        {
            return error.TooManyDevices;
        }
        if (existing == null) {
            try self.devices.append(self.allocator, .{
                .id = device_id,
                .last_seen_us = now_us,
                .catalog_query_needed = true,
                .catalog_next_query_us = saturatingAdd(
                    now_us,
                    query_initial_delay_us,
                ),
                .device_info_query_needed = true,
                .device_info_next_query_us = saturatingAdd(
                    now_us,
                    query_initial_delay_us,
                ),
            });
        }
        const index = existing orelse self.devices.items.len - 1;
        const device = &self.devices.items[index];
        device.last_seen_us = now_us;
        device.last_keepalive_us = now_us;
        device.last_sn = sn;
        device.keepalive_ok = status_ok;
        device.online = status_ok;
    }

    fn applyCatalog(
        self: *Gb28181Signaling,
        device_id: [id_bytes]u8,
        sn: u32,
        items: []const CatalogItem,
        now_us: u64,
    ) Error!void {
        if (items.len > self.maximum_catalog_items_per_device) {
            return error.TooManyCatalogItems;
        }
        const existing = self.findDeviceIndex(device_id);
        if (existing == null and
            self.devices.items.len >= self.maximum_devices)
        {
            return error.TooManyDevices;
        }
        const owned_items = try self.copyCatalogItems(items);
        errdefer freeCatalog(self.allocator, owned_items);
        if (existing == null) {
            try self.devices.append(self.allocator, .{
                .id = device_id,
                .last_seen_us = now_us,
                .catalog_query_needed = false,
                .catalog_next_query_us = null,
                .device_info_query_needed = true,
                .device_info_next_query_us = saturatingAdd(
                    now_us,
                    query_initial_delay_us,
                ),
            });
        }
        const index = existing orelse self.devices.items.len - 1;
        const device = &self.devices.items[index];
        freeCatalog(self.allocator, device.catalog);
        device.catalog = owned_items;
        device.catalog_fetched_at_us = now_us;
        device.catalog_query_needed = false;
        device.catalog_next_query_us = null;
        device.last_seen_us = now_us;
        device.last_sn = sn;
        device.online = true;
    }

    fn applyDeviceInfo(
        self: *Gb28181Signaling,
        device_id: [id_bytes]u8,
        sn: u32,
        response: DeviceInfoResponse,
        now_us: u64,
    ) Error!void {
        const existing = self.findDeviceIndex(device_id);
        if (existing == null and
            self.devices.items.len >= self.maximum_devices)
        {
            return error.TooManyDevices;
        }
        var owned_info = try self.copyDeviceInfo(response);
        errdefer freeDeviceInfo(self.allocator, &owned_info);
        if (existing == null) {
            try self.devices.append(self.allocator, .{
                .id = device_id,
                .last_seen_us = now_us,
                .catalog_query_needed = true,
                .catalog_next_query_us = saturatingAdd(
                    now_us,
                    query_initial_delay_us,
                ),
                .device_info_query_needed = false,
                .device_info_next_query_us = null,
            });
        }
        const index = existing orelse self.devices.items.len - 1;
        const device = &self.devices.items[index];
        if (device.device_info) |*old| {
            freeDeviceInfo(self.allocator, old);
        }
        device.device_info = owned_info;
        device.info_fetched_at_us = now_us;
        device.device_info_query_needed = false;
        device.device_info_next_query_us = null;
        device.last_seen_us = now_us;
        device.last_sn = sn;
        device.online = true;
    }

    fn findDeviceIndex(
        self: *const Gb28181Signaling,
        id: [id_bytes]u8,
    ) ?usize {
        for (self.devices.items, 0..) |device, index| {
            if (std.mem.eql(u8, &device.id, &id)) return index;
        }
        return null;
    }

    fn copyCatalogItems(
        self: *Gb28181Signaling,
        source: []const CatalogItem,
    ) Error![]CatalogItem {
        const items = try self.allocator.alloc(CatalogItem, source.len);
        var built: usize = 0;
        errdefer {
            for (items[0..built]) |*item| {
                freeCatalogItem(self.allocator, item);
            }
            self.allocator.free(items);
        }
        for (source) |item| {
            items[built] = try copyCatalogItem(
                self.allocator,
                item,
                self.maximum_field_bytes,
            );
            built += 1;
        }
        return items;
    }

    fn copyDeviceInfo(
        self: *Gb28181Signaling,
        source: DeviceInfoResponse,
    ) Error!DeviceInfo {
        var result: DeviceInfo = .{ .channel = source.channel };
        errdefer freeDeviceInfo(self.allocator, &result);
        result.result = try dupeOptional(
            self.allocator,
            source.result,
            self.maximum_field_bytes,
        );
        result.device_name = try dupeOptional(
            self.allocator,
            source.device_name,
            self.maximum_field_bytes,
        );
        result.manufacturer = try dupeOptional(
            self.allocator,
            source.manufacturer,
            self.maximum_field_bytes,
        );
        result.model = try dupeOptional(
            self.allocator,
            source.model,
            self.maximum_field_bytes,
        );
        result.firmware = try dupeOptional(
            self.allocator,
            source.firmware,
            self.maximum_field_bytes,
        );
        return result;
    }
};

fn copyCatalogItem(
    allocator: std.mem.Allocator,
    source: CatalogItem,
    maximum_bytes: usize,
) Error!CatalogItem {
    var result: CatalogItem = .{
        .device_id = source.device_id,
        .status = source.status,
    };
    errdefer freeCatalogItem(allocator, &result);
    result.name = try dupeOptional(allocator, source.name, maximum_bytes);
    result.manufacturer = try dupeOptional(
        allocator,
        source.manufacturer,
        maximum_bytes,
    );
    result.model = try dupeOptional(
        allocator,
        source.model,
        maximum_bytes,
    );
    result.owner = try dupeOptional(
        allocator,
        source.owner,
        maximum_bytes,
    );
    result.civil_code = try dupeOptional(
        allocator,
        source.civil_code,
        maximum_bytes,
    );
    result.address = try dupeOptional(
        allocator,
        source.address,
        maximum_bytes,
    );
    result.parent_id = try dupeOptional(
        allocator,
        source.parent_id,
        maximum_bytes,
    );
    result.longitude = try dupeOptional(
        allocator,
        source.longitude,
        maximum_bytes,
    );
    result.latitude = try dupeOptional(
        allocator,
        source.latitude,
        maximum_bytes,
    );
    return result;
}

fn dupeOptional(
    allocator: std.mem.Allocator,
    source: ?[]const u8,
    maximum_bytes: usize,
) Error!?[]const u8 {
    const value = source orelse return null;
    if (value.len == 0) return null;
    if (value.len > maximum_bytes) return error.InvalidField;
    return try allocator.dupe(u8, value);
}

fn freeOptional(allocator: std.mem.Allocator, value: *?[]const u8) void {
    if (value.*) |bytes| {
        if (bytes.len != 0) allocator.free(bytes);
    }
    value.* = null;
}

fn freeCatalogItem(
    allocator: std.mem.Allocator,
    item: *CatalogItem,
) void {
    freeOptional(allocator, &item.name);
    freeOptional(allocator, &item.manufacturer);
    freeOptional(allocator, &item.model);
    freeOptional(allocator, &item.owner);
    freeOptional(allocator, &item.civil_code);
    freeOptional(allocator, &item.address);
    freeOptional(allocator, &item.parent_id);
    freeOptional(allocator, &item.longitude);
    freeOptional(allocator, &item.latitude);
    item.* = undefined;
}

fn freeCatalog(
    allocator: std.mem.Allocator,
    items: []CatalogItem,
) void {
    for (items) |*item| freeCatalogItem(allocator, item);
    if (items.len != 0) allocator.free(items);
}

fn freeDeviceInfo(
    allocator: std.mem.Allocator,
    info: *DeviceInfo,
) void {
    freeOptional(allocator, &info.result);
    freeOptional(allocator, &info.device_name);
    freeOptional(allocator, &info.manufacturer);
    freeOptional(allocator, &info.model);
    freeOptional(allocator, &info.firmware);
    info.* = undefined;
}

fn freeDevice(allocator: std.mem.Allocator, device: *Device) void {
    freeCatalog(allocator, device.catalog);
    if (device.device_info) |*info| freeDeviceInfo(allocator, info);
    device.* = undefined;
}

fn parseAddressHeader(value: []const u8) !sip.uri.Uri {
    const trimmed = std.mem.trim(u8, value, " \t");
    var uri_text = trimmed;
    if (std.mem.indexOfScalar(u8, trimmed, '<')) |open| {
        const close = std.mem.indexOfScalarPos(
            u8,
            trimmed,
            open + 1,
            '>',
        ) orelse return error.InvalidUri;
        uri_text = std.mem.trim(u8, trimmed[open + 1 .. close], " \t");
    } else {
        const semicolon = std.mem.indexOfScalar(u8, trimmed, ';') orelse
            trimmed.len;
        uri_text = std.mem.trim(u8, trimmed[0..semicolon], " \t");
    }
    return sip.uri.parse(uri_text);
}

fn isManScDpContentType(content_type: ?[]const u8) bool {
    const raw = content_type orelse return false;
    const semicolon = std.mem.indexOfScalar(u8, raw, ';') orelse raw.len;
    const media_type = std.mem.trim(u8, raw[0..semicolon], " \t");
    return std.ascii.eqlIgnoreCase(media_type, "application/manscdp+xml");
}

fn isTwentyDigits(text: []const u8) bool {
    if (text.len != id_bytes) return false;
    for (text) |character| {
        if (!std.ascii.isDigit(character)) return false;
    }
    return true;
}

fn isXmlWhitespace(character: u8) bool {
    return character == ' ' or character == '\t' or
        character == '\r' or character == '\n';
}

fn isWhitespace(text: []const u8) bool {
    for (text) |character| {
        if (!isXmlWhitespace(character)) return false;
    }
    return true;
}

fn saturatingAdd(left: u64, right: u64) u64 {
    return left +| right;
}

fn considerDeadline(earliest: *?u64, candidate: u64) void {
    if (earliest.* == null or candidate < earliest.*.?) {
        earliest.* = candidate;
    }
}

test "GB28181 parses Keepalive and Catalog responses with escaped text" {
    const allocator = std.testing.allocator;
    const keepalive_body =
        "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n" ++
        "<Notify><CmdType>Keepalive</CmdType><SN>42</SN>" ++
        "<DeviceID>34020000001320000001</DeviceID>" ++
        "<Status>OK</Status></Notify>";
    var keepalive = try parseMessage(allocator, keepalive_body, .{});
    defer keepalive.deinit();
    const keepalive_value = switch (keepalive.message) {
        .keepalive => |value| value,
        else => return error.TestExpectedKeepalive,
    };
    try std.testing.expectEqual(@as(u32, 42), keepalive_value.sn);
    try std.testing.expectEqualStrings(
        "34020000001320000001",
        keepalive_value.device_id,
    );
    try std.testing.expect(keepalive_value.status_ok);

    const catalog_body =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n" ++
        "<Response>\r\n" ++
        "<CmdType>Catalog</CmdType><SN>7</SN>" ++
        "<DeviceID>34020000001320000001</DeviceID>" ++
        "<SumNum>1</SumNum>" ++
        "<DeviceList Num=\"1\"><Item>" ++
        "<DeviceID>34020000001320000002</DeviceID>" ++
        "<Name>Gate &amp; Yard</Name>" ++
        "<Manufacturer>Acme</Manufacturer><Model>Cam-1</Model>" ++
        "<Owner>Ops</Owner><CivilCode>110000</CivilCode>" ++
        "<Address>Main Street</Address><ParentID>0</ParentID>" ++
        "<Status>ON</Status><Longitude>116.3</Longitude>" ++
        "<Latitude>39.9</Latitude><Unknown>ignored</Unknown>" ++
        "</Item></DeviceList></Response>";
    var catalog = try parseMessage(allocator, catalog_body, .{});
    defer catalog.deinit();
    const catalog_value = switch (catalog.message) {
        .catalog_response => |value| value,
        else => return error.TestExpectedCatalog,
    };
    try std.testing.expectEqual(@as(u32, 1), catalog_value.sum_num);
    try std.testing.expectEqual(@as(usize, 1), catalog_value.items.len);
    try std.testing.expectEqualStrings(
        "Gate & Yard",
        catalog_value.items[0].name.?,
    );
    try std.testing.expectEqual(
        CatalogStatus.on,
        catalog_value.items[0].status,
    );
}

test "GB28181 query builders round-trip and parser rejects unsafe XML" {
    const allocator = std.testing.allocator;
    const query_xml = try buildCatalogQuery(
        allocator,
        "34020000001320000001",
        123,
    );
    defer allocator.free(query_xml);
    var parsed = try parseMessage(allocator, query_xml, .{});
    defer parsed.deinit();
    const query = switch (parsed.message) {
        .catalog_query => |value| value,
        else => return error.TestExpectedCatalogQuery,
    };
    try std.testing.expectEqual(@as(u32, 123), query.sn);
    try std.testing.expectEqualStrings(
        "34020000001320000001",
        query.device_id,
    );

    try std.testing.expectError(
        error.InvalidXml,
        parseMessage(
            allocator,
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Notify/>",
            .{},
        ),
    );
    try std.testing.expectError(
        error.InvalidField,
        parseMessage(
            allocator,
            "<Notify><CmdType>Keepalive</CmdType><SN>1</SN>" ++
                "<DeviceID>123</DeviceID></Notify>",
            .{},
        ),
    );
    try std.testing.expectError(
        error.TooManyCatalogItems,
        parseMessage(
            allocator,
            "<Response><CmdType>Catalog</CmdType><SN>1</SN>" ++
                "<DeviceID>34020000001320000001</DeviceID>" ++
                "<SumNum>2</SumNum><DeviceList Num=\"2\">" ++
                "<Item><DeviceID>34020000001320000002</DeviceID></Item>" ++
                "<Item><DeviceID>34020000001320000003</DeviceID></Item>" ++
                "</DeviceList></Response>",
            .{ .maximum_catalog_items = 1 },
        ),
    );
}

test "GB28181 signaling stores device state and expires keepalive" {
    const allocator = std.testing.allocator;
    var signaling = try Gb28181Signaling.init(allocator, .{
        .platform_id = "34020000002000000001",
        .domain = "3402000000",
        .keepalive_timeout_us = 60_000_000,
        .maximum_devices = 4,
        .maximum_catalog_items_per_device = 4,
    });
    defer signaling.deinit();
    const device_id = "34020000001320000001";
    const keepalive =
        "<Notify><CmdType>Keepalive</CmdType><SN>1</SN>" ++
        "<DeviceID>" ++ device_id ++
        "</DeviceID><Status>OK</Status></Notify>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "Application/MANSCDP+xml",
            keepalive,
            1_000_000,
        ),
    );
    const catalog =
        "<Response><CmdType>Catalog</CmdType><SN>2</SN>" ++
        "<DeviceID>" ++ device_id ++
        "</DeviceID><SumNum>1</SumNum>" ++
        "<DeviceList Num=\"1\"><Item>" ++
        "<DeviceID>34020000001320000002</DeviceID>" ++
        "<Name>Camera</Name><Status>ON</Status>" ++
        "</Item></DeviceList></Response>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml; charset=GB2312",
            catalog,
            2_000_000,
        ),
    );
    var stats = signaling.stats();
    try std.testing.expectEqual(@as(usize, 1), stats.devices);
    try std.testing.expectEqual(@as(usize, 1), stats.online_devices);
    try std.testing.expectEqual(@as(usize, 1), stats.catalog_items);
    try std.testing.expectEqual(@as(u64, 1), stats.keepalives_received);
    try std.testing.expectEqual(@as(u64, 1), stats.catalog_responses_received);

    signaling.poll(62_000_000);
    stats = signaling.stats();
    try std.testing.expectEqual(@as(usize, 0), stats.online_devices);
    try std.testing.expectEqual(@as(u64, 1), stats.offline_transitions);
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.forbidden,
        signaling.handleIncoming(
            device_id,
            false,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml",
            keepalive,
            62_000_000,
        ),
    );
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.unsupported_media_type,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "text/plain",
            keepalive,
            62_000_000,
        ),
    );
}

test "GB28181 signaling stores DeviceInfo and enforces capacity" {
    const allocator = std.testing.allocator;
    var signaling = try Gb28181Signaling.init(allocator, .{
        .platform_id = "34020000002000000001",
        .domain = "3402000000",
        .maximum_devices = 1,
        .maximum_catalog_items_per_device = 2,
    });
    defer signaling.deinit();
    const device_id = "34020000001320000001";
    const device_info =
        "<Response><CmdType>DeviceInfo</CmdType><SN>8</SN>" ++
        "<DeviceID>" ++ device_id ++ "</DeviceID>" ++
        "<Result>OK</Result><DeviceName>Edge &amp; Door</DeviceName>" ++
        "<Manufacturer>Acme</Manufacturer><Model>Cam-1</Model>" ++
        "<Firmware>1.2.3</Firmware><Channel>4</Channel></Response>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml",
            device_info,
            5_000_000,
        ),
    );
    const record = signaling.deviceById(device_id) orelse
        return error.TestExpectedGb28181Device;
    const info = record.device_info orelse
        return error.TestExpectedGb28181DeviceInfo;
    try std.testing.expectEqualStrings("Edge & Door", info.device_name.?);
    try std.testing.expectEqualStrings("1.2.3", info.firmware.?);
    try std.testing.expectEqual(@as(?u32, 4), info.channel);
    try std.testing.expectEqual(@as(u64, 1), signaling.stats().device_info_responses_received);

    const other_id = "34020000001320000002";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.service_unavailable,
        signaling.handleIncoming(
            other_id,
            true,
            other_id,
            "34020000002000000001",
            "application/manscdp+xml",
            "<Notify><CmdType>Keepalive</CmdType><SN>1</SN>" ++
                "<DeviceID>" ++ other_id ++
                "</DeviceID><Status>OK</Status></Notify>",
            6_000_000,
        ),
    );
    const device_info_query = try buildDeviceInfoQuery(
        allocator,
        device_id,
        9,
    );
    defer allocator.free(device_info_query);
    var parsed = try parseMessage(allocator, device_info_query, .{});
    defer parsed.deinit();
    switch (parsed.message) {
        .device_info_query => {},
        else => return error.TestExpectedDeviceInfoQuery,
    }
}

test "GB28181 schedules query retries and sequences Catalog before DeviceInfo" {
    const allocator = std.testing.allocator;
    var signaling = try Gb28181Signaling.init(allocator, .{
        .platform_id = "34020000002000000001",
        .domain = "3402000000",
    });
    defer signaling.deinit();
    const device_id = "34020000001320000001";
    const keepalive =
        "<Notify><CmdType>Keepalive</CmdType><SN>1</SN>" ++
        "<DeviceID>" ++ device_id ++
        "</DeviceID><Status>OK</Status></Notify>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml",
            keepalive,
            1_000_000,
        ),
    );
    try std.testing.expect(signaling.pendingQuery(1_000_000) == null);
    const first_query = signaling.pendingQuery(1_100_000) orelse
        return error.TestExpectedQuery;
    try std.testing.expectEqual(QueryKind.catalog, first_query.kind);
    try std.testing.expectEqual(@as(u32, 1), first_query.sn);
    signaling.markQuerySent(first_query, 1_100_000);
    try std.testing.expect(signaling.pendingQuery(1_200_000) == null);
    const retry_query = signaling.pendingQuery(6_100_000) orelse
        return error.TestExpectedQuery;
    try std.testing.expectEqual(QueryKind.catalog, retry_query.kind);
    try std.testing.expectEqual(@as(u32, 2), retry_query.sn);
    signaling.markQuerySent(retry_query, 6_100_000);

    const catalog_response =
        "<Response><CmdType>Catalog</CmdType><SN>2</SN>" ++
        "<DeviceID>" ++ device_id ++ "</DeviceID><SumNum>0</SumNum>" ++
        "<DeviceList Num=\"0\"></DeviceList></Response>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml",
            catalog_response,
            6_200_000,
        ),
    );
    const info_query = signaling.pendingQuery(6_200_000) orelse
        return error.TestExpectedQuery;
    try std.testing.expectEqual(QueryKind.device_info, info_query.kind);
    try std.testing.expectEqual(@as(u32, 3), info_query.sn);
    signaling.markQuerySent(info_query, 6_200_000);
    const device_info_response =
        "<Response><CmdType>DeviceInfo</CmdType><SN>3</SN>" ++
        "<DeviceID>" ++ device_id ++ "</DeviceID><Result>OK</Result>" ++
        "<DeviceName>Camera</DeviceName><Channel>1</Channel></Response>";
    try std.testing.expectEqual(
        sip_endpoint.MessageDecision.accept,
        signaling.handleIncoming(
            device_id,
            true,
            device_id,
            "34020000002000000001",
            "application/manscdp+xml",
            device_info_response,
            6_300_000,
        ),
    );
    try std.testing.expect(signaling.pendingQuery(6_400_000) == null);
    const stats = signaling.stats();
    try std.testing.expectEqual(@as(u64, 2), stats.catalog_queries_sent);
    try std.testing.expectEqual(@as(u64, 1), stats.device_info_queries_sent);
    try std.testing.expect(signaling.requestCatalog(device_id));
    const manual_query = signaling.pendingQuery(6_400_000) orelse
        return error.TestExpectedQuery;
    try std.testing.expectEqual(QueryKind.catalog, manual_query.kind);
}
