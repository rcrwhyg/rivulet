const std = @import("std");

pub const ns_soap12 = "http://www.w3.org/2003/05/soap-envelope";
pub const ns_ws_addr = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
pub const ns_ws_discovery = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
pub const ns_wsse =
    "http://docs.oasis-open.org/wss/2004/01/" ++
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";
pub const ns_wsu =
    "http://docs.oasis-open.org/wss/2004/01/" ++
    "oasis-200401-wss-wssecurity-utility-1.0.xsd";
pub const ns_onvif_network = "http://www.onvif.org/ver10/network/wsdl";
pub const ns_onvif_device = "http://www.onvif.org/ver10/device/wsdl";
pub const ns_onvif_media = "http://www.onvif.org/ver10/media/wsdl";
pub const ns_onvif_schema = "http://www.onvif.org/ver10/schema";
pub const ns_onvif_error = "http://www.onvif.org/ver10/error";
pub const ns_xml = "http://www.w3.org/XML/1998/namespace";

pub const ParseError = error{
    InvalidXml,
    XmlTooLarge,
    DepthTooLarge,
    TooManyNodes,
    TooManyAttributes,
    AttributeTooLarge,
    TextTooLarge,
    OutOfMemory,
};

pub const Limits = struct {
    max_bytes: usize = 64 * 1024,
    max_depth: usize = 16,
    max_nodes: usize = 1_024,
    max_attributes: usize = 32,
    max_name_bytes: usize = 128,
    max_value_bytes: usize = 4_096,
    max_text_bytes: usize = 64 * 1024,
};

pub const Attribute = struct {
    prefix: []const u8,
    local_name: []const u8,
    namespace: []const u8,
    value: []const u8,

    pub fn is(self: *const Attribute, local_name: []const u8) bool {
        return std.mem.eql(u8, self.local_name, local_name);
    }

    pub fn isNamed(
        self: *const Attribute,
        namespace: []const u8,
        local_name: []const u8,
    ) bool {
        return std.mem.eql(u8, self.namespace, namespace) and
            std.mem.eql(u8, self.local_name, local_name);
    }
};

pub const Namespace = struct {
    prefix: []const u8,
    uri: []const u8,
};

pub const Node = struct {
    prefix: []const u8,
    local_name: []const u8,
    namespace: []const u8,
    namespaces: []const Namespace,
    attributes: []const Attribute,
    children: []const *const Node,
    text: []const u8,

    pub fn isNamed(
        self: *const Node,
        namespace: []const u8,
        local_name: []const u8,
    ) bool {
        return std.mem.eql(u8, self.namespace, namespace) and
            std.mem.eql(u8, self.local_name, local_name);
    }

    pub fn isLocal(self: *const Node, local_name: []const u8) bool {
        return std.mem.eql(u8, self.local_name, local_name);
    }

    pub fn child(
        self: *const Node,
        namespace: []const u8,
        local_name: []const u8,
    ) ?*const Node {
        for (self.children) |candidate| {
            if (candidate.isNamed(namespace, local_name)) return candidate;
        }
        return null;
    }

    pub fn childLocal(self: *const Node, local_name: []const u8) ?*const Node {
        for (self.children) |candidate| {
            if (candidate.isLocal(local_name)) return candidate;
        }
        return null;
    }

    pub fn attribute(self: *const Node, local_name: []const u8) ?[]const u8 {
        for (self.attributes) |candidate| {
            if (candidate.is(local_name)) return candidate.value;
        }
        return null;
    }

    pub fn attributeNamed(
        self: *const Node,
        namespace: []const u8,
        local_name: []const u8,
    ) ?[]const u8 {
        for (self.attributes) |candidate| {
            if (candidate.isNamed(namespace, local_name)) {
                return candidate.value;
            }
        }
        return null;
    }

    pub fn resolvePrefix(
        self: *const Node,
        prefix: []const u8,
    ) ?[]const u8 {
        if (std.mem.eql(u8, prefix, "xml")) return ns_xml;
        for (self.namespaces) |namespace| {
            if (std.mem.eql(u8, namespace.prefix, prefix)) {
                return namespace.uri;
            }
        }
        if (prefix.len == 0) return "";
        return null;
    }
};

const AttributeDraft = struct {
    prefix: []const u8,
    local_name: []const u8,
    value: []const u8,
    is_namespace: bool,
};

const NamespaceBinding = struct {
    prefix: []const u8,
    uri: []const u8,
    parent: ?*const NamespaceBinding,
};

pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    root: *const Node,

    pub fn parse(
        allocator: std.mem.Allocator,
        input: []const u8,
    ) ParseError!Document {
        return parseWithLimits(allocator, input, .{});
    }

    pub fn parseWithLimits(
        allocator: std.mem.Allocator,
        input: []const u8,
        limits: Limits,
    ) ParseError!Document {
        if (limits.max_bytes == 0 or limits.max_depth == 0 or
            limits.max_nodes == 0 or limits.max_attributes == 0 or
            limits.max_name_bytes == 0 or limits.max_value_bytes == 0 or
            limits.max_text_bytes == 0)
        {
            return error.InvalidXml;
        }
        if (input.len == 0 or input.len > limits.max_bytes) {
            return if (input.len > limits.max_bytes)
                error.XmlTooLarge
            else
                error.InvalidXml;
        }
        if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidXml;
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        var parser: Parser = .{
            .arena = arena.allocator(),
            .input = input,
            .limits = limits,
        };
        if (std.mem.startsWith(u8, parser.input, "\xef\xbb\xbf")) {
            parser.pos = 3;
        }
        try parser.skipProlog();
        const root = try parser.parseElement(null, 0);
        try parser.skipProlog();
        if (parser.pos != input.len) return error.InvalidXml;
        return .{ .arena = arena, .root = root };
    }

    pub fn deinit(self: *Document) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

const Parser = struct {
    arena: std.mem.Allocator,
    input: []const u8,
    pos: usize = 0,
    limits: Limits,
    node_count: usize = 0,

    fn skipProlog(self: *Parser) ParseError!void {
        while (true) {
            self.skipWhitespace();
            if (self.startsWith("<!--")) {
                try self.skipComment();
                continue;
            }
            if (self.startsWith("<?")) {
                try self.skipDeclaration();
                continue;
            }
            break;
        }
    }

    fn skipWhitespace(self: *Parser) void {
        while (self.pos < self.input.len and
            isWhitespace(self.input[self.pos]))
        {
            self.pos += 1;
        }
    }

    fn skipComment(self: *Parser) ParseError!void {
        const end = std.mem.indexOfPos(
            u8,
            self.input,
            self.pos + 4,
            "-->",
        ) orelse return error.InvalidXml;
        if (std.mem.indexOf(
            u8,
            self.input[self.pos + 4 .. end],
            "--",
        ) != null) return error.InvalidXml;
        if (end + 3 - self.pos > self.limits.max_value_bytes) {
            return error.AttributeTooLarge;
        }
        self.pos = end + 3;
    }

    fn skipDeclaration(self: *Parser) ParseError!void {
        const end = std.mem.indexOfPos(
            u8,
            self.input,
            self.pos + 2,
            "?>",
        ) orelse return error.InvalidXml;
        if (end + 2 - self.pos > 256) return error.AttributeTooLarge;
        self.pos = end + 2;
    }

    fn parseElement(
        self: *Parser,
        parent_scope: ?*const NamespaceBinding,
        depth: usize,
    ) ParseError!*const Node {
        if (depth >= self.limits.max_depth) return error.DepthTooLarge;
        self.node_count += 1;
        if (self.node_count > self.limits.max_nodes) {
            return error.TooManyNodes;
        }
        if (!self.consumeByte('<')) return error.InvalidXml;
        if (self.pos >= self.input.len or self.input[self.pos] == '/') {
            return error.InvalidXml;
        }
        const name = try self.parseName();
        const name_parts = try splitQName(name);

        var drafts: std.ArrayListUnmanaged(AttributeDraft) = .empty;
        var self_closing = false;
        while (true) {
            self.skipWhitespace();
            if (self.consumeByte('>')) break;
            if (self.startsWith("/>")) {
                self.pos += 2;
                self_closing = true;
                break;
            }
            if (drafts.items.len >= self.limits.max_attributes) {
                return error.TooManyAttributes;
            }
            const attribute_name = try self.parseName();
            const attribute_parts = try splitQName(attribute_name);
            self.skipWhitespace();
            if (!self.consumeByte('=')) return error.InvalidXml;
            self.skipWhitespace();
            const value = try self.parseAttributeValue();
            for (drafts.items) |existing| {
                if (std.mem.eql(
                    u8,
                    existing.local_name,
                    attribute_parts.local_name,
                ) and std.mem.eql(
                    u8,
                    existing.prefix,
                    attribute_parts.prefix,
                )) {
                    return error.InvalidXml;
                }
            }
            const is_namespace = std.mem.eql(
                u8,
                attribute_parts.prefix,
                "xmlns",
            ) or (attribute_parts.prefix.len == 0 and
                std.mem.eql(u8, attribute_parts.local_name, "xmlns"));
            if (is_namespace) {
                if (std.mem.eql(u8, attribute_parts.prefix, "xmlns") and
                    std.mem.eql(u8, attribute_parts.local_name, "xmlns"))
                {
                    return error.InvalidXml;
                }
                const declared_prefix = if (attribute_parts.prefix.len == 0)
                    ""
                else
                    attribute_parts.local_name;
                try validateNamespaceDeclaration(declared_prefix, value);
            }
            try drafts.append(self.arena, .{
                .prefix = attribute_parts.prefix,
                .local_name = attribute_parts.local_name,
                .value = value,
                .is_namespace = is_namespace,
            });
        }

        var scope = parent_scope;
        for (drafts.items) |draft| {
            if (!draft.is_namespace) continue;
            const binding = try self.arena.create(NamespaceBinding);
            binding.* = .{
                .prefix = if (draft.prefix.len == 0)
                    ""
                else if (std.mem.eql(u8, draft.prefix, "xmlns"))
                    draft.local_name
                else
                    "",
                .uri = draft.value,
                .parent = scope,
            };
            scope = binding;
        }

        const element_namespace = try resolvePrefix(scope, name_parts.prefix);
        var attributes: std.ArrayListUnmanaged(Attribute) = .empty;
        for (drafts.items) |draft| {
            if (draft.is_namespace) continue;
            const attribute_namespace = if (draft.prefix.len == 0)
                ""
            else if (std.mem.eql(u8, draft.prefix, "xml"))
                ns_xml
            else
                try resolvePrefix(scope, draft.prefix);
            for (attributes.items) |existing| {
                if (std.mem.eql(
                    u8,
                    existing.local_name,
                    draft.local_name,
                ) and std.mem.eql(
                    u8,
                    existing.namespace,
                    attribute_namespace,
                )) {
                    return error.InvalidXml;
                }
            }
            try attributes.append(self.arena, .{
                .prefix = draft.prefix,
                .local_name = draft.local_name,
                .namespace = attribute_namespace,
                .value = draft.value,
            });
        }

        var namespaces: std.ArrayListUnmanaged(Namespace) = .empty;
        var scope_cursor = scope;
        while (scope_cursor) |binding| : (scope_cursor = binding.parent) {
            var shadowed = false;
            for (namespaces.items) |existing| {
                if (std.mem.eql(u8, existing.prefix, binding.prefix)) {
                    shadowed = true;
                    break;
                }
            }
            if (!shadowed) {
                try namespaces.append(self.arena, .{
                    .prefix = binding.prefix,
                    .uri = binding.uri,
                });
            }
        }
        const resolved_namespaces = try namespaces.toOwnedSlice(self.arena);

        const node = try self.arena.create(Node);
        if (self_closing) {
            node.* = .{
                .prefix = name_parts.prefix,
                .local_name = name_parts.local_name,
                .namespace = element_namespace,
                .namespaces = resolved_namespaces,
                .attributes = try attributes.toOwnedSlice(self.arena),
                .children = &.{},
                .text = &.{},
            };
            return node;
        }

        var children: std.ArrayListUnmanaged(*const Node) = .empty;
        var text_buffer: std.ArrayListUnmanaged(u8) = .empty;
        while (true) {
            if (self.pos >= self.input.len) return error.InvalidXml;
            if (self.startsWith("</")) {
                self.pos += 2;
                const end_name = try self.parseName();
                if (!std.mem.eql(u8, end_name, name)) return error.InvalidXml;
                self.skipWhitespace();
                if (!self.consumeByte('>')) return error.InvalidXml;
                break;
            }
            if (self.startsWith("<!--")) {
                try self.skipComment();
                continue;
            }
            if (self.startsWith("<![CDATA[")) {
                const start = self.pos + 9;
                const end = std.mem.indexOfPos(
                    u8,
                    self.input,
                    start,
                    "]]>",
                ) orelse return error.InvalidXml;
                try self.appendText(&text_buffer, self.input[start..end]);
                self.pos = end + 3;
                continue;
            }
            if (self.startsWith("<?")) return error.InvalidXml;
            if (self.startsWith("<!")) return error.InvalidXml;
            if (self.input[self.pos] == '<') {
                try children.append(
                    self.arena,
                    try self.parseElement(scope, depth + 1),
                );
                continue;
            }
            const start = self.pos;
            self.pos = std.mem.indexOfScalarPos(
                u8,
                self.input,
                self.pos,
                '<',
            ) orelse return error.InvalidXml;
            if (std.mem.indexOf(u8, self.input[start..self.pos], "]]>")) |_| {
                return error.InvalidXml;
            }
            try self.appendDecodedText(&text_buffer, self.input[start..self.pos]);
        }

        const trimmed = std.mem.trim(u8, text_buffer.items, " \t\r\n");
        node.* = .{
            .prefix = name_parts.prefix,
            .local_name = name_parts.local_name,
            .namespace = element_namespace,
            .namespaces = resolved_namespaces,
            .attributes = try attributes.toOwnedSlice(self.arena),
            .children = try children.toOwnedSlice(self.arena),
            .text = if (trimmed.len == 0)
                &.{}
            else
                try self.arena.dupe(u8, trimmed),
        };
        return node;
    }

    fn parseName(self: *Parser) ParseError![]const u8 {
        const start = self.pos;
        if (self.pos >= self.input.len or !isNameStart(self.input[self.pos])) {
            return error.InvalidXml;
        }
        self.pos += 1;
        while (self.pos < self.input.len and
            isNameCharacter(self.input[self.pos]))
        {
            self.pos += 1;
            if (self.pos - start > self.limits.max_name_bytes) {
                return error.AttributeTooLarge;
            }
        }
        return self.input[start..self.pos];
    }

    fn parseAttributeValue(self: *Parser) ParseError![]const u8 {
        if (self.pos >= self.input.len) return error.InvalidXml;
        const quote = self.input[self.pos];
        if (quote != '"' and quote != '\'') return error.InvalidXml;
        self.pos += 1;
        const start = self.pos;
        while (self.pos < self.input.len and self.input[self.pos] != quote) {
            if (self.input[self.pos] == '<') return error.InvalidXml;
            self.pos += 1;
        }
        if (self.pos >= self.input.len) return error.InvalidXml;
        const raw = self.input[start..self.pos];
        self.pos += 1;
        var decoded: std.ArrayListUnmanaged(u8) = .empty;
        try decodeXmlText(
            self.arena,
            &decoded,
            raw,
            self.limits.max_value_bytes,
        );
        return decoded.toOwnedSlice(self.arena);
    }

    fn appendDecodedText(
        self: *Parser,
        output: *std.ArrayListUnmanaged(u8),
        raw: []const u8,
    ) ParseError!void {
        try decodeXmlText(
            self.arena,
            output,
            raw,
            self.limits.max_text_bytes,
        );
    }

    fn appendText(
        self: *Parser,
        output: *std.ArrayListUnmanaged(u8),
        raw: []const u8,
    ) ParseError!void {
        if (raw.len > self.limits.max_text_bytes -| output.items.len) {
            return error.TextTooLarge;
        }
        try output.appendSlice(self.arena, raw);
    }

    fn startsWith(self: *const Parser, text: []const u8) bool {
        return std.mem.startsWith(u8, self.input[self.pos..], text);
    }

    fn consumeByte(self: *Parser, byte: u8) bool {
        if (self.pos >= self.input.len or self.input[self.pos] != byte) {
            return false;
        }
        self.pos += 1;
        return true;
    }
};

const QNameParts = struct {
    prefix: []const u8,
    local_name: []const u8,
};

fn splitQName(name: []const u8) ParseError!QNameParts {
    if (name.len == 0) return error.InvalidXml;
    if (std.mem.indexOfScalar(u8, name, ':')) |colon| {
        if (colon == 0 or colon + 1 >= name.len) return error.InvalidXml;
        const local = name[colon + 1 ..];
        if (std.mem.indexOfScalar(u8, local, ':') != null) {
            return error.InvalidXml;
        }
        if (!isNameStart(local[0])) return error.InvalidXml;
        return .{ .prefix = name[0..colon], .local_name = local };
    }
    return .{ .prefix = "", .local_name = name };
}

fn validateNamespaceDeclaration(
    declared_prefix: []const u8,
    value: []const u8,
) ParseError!void {
    if (std.mem.eql(u8, declared_prefix, "xmlns")) {
        return error.InvalidXml;
    }
    if (std.mem.eql(u8, declared_prefix, "xml")) {
        if (!std.mem.eql(u8, value, ns_xml)) {
            return error.InvalidXml;
        }
    }
    if (value.len == 0) {
        // Undeclaring the default namespace is permitted in XML Namespaces 1.1.
        if (declared_prefix.len == 0) return;
        return error.InvalidXml;
    }
    for (value) |byte| {
        if (byte <= 0x20 or byte == '<' or byte == '>') {
            return error.InvalidXml;
        }
    }
}

fn resolvePrefix(
    scope: ?*const NamespaceBinding,
    prefix: []const u8,
) ParseError![]const u8 {
    if (std.mem.eql(u8, prefix, "xml")) return ns_xml;
    var current = scope;
    while (current) |binding| {
        if (std.mem.eql(u8, binding.prefix, prefix)) return binding.uri;
        current = binding.parent;
    }
    if (prefix.len == 0) return "";
    return error.InvalidXml;
}

fn decodeXmlText(
    allocator: std.mem.Allocator,
    output: *std.ArrayListUnmanaged(u8),
    raw: []const u8,
    maximum: usize,
) ParseError!void {
    var cursor: usize = 0;
    while (cursor < raw.len) {
        if (raw[cursor] == '&') {
            const end = std.mem.indexOfScalarPos(
                u8,
                raw,
                cursor + 1,
                ';',
            ) orelse return error.InvalidXml;
            if (end - cursor > 16) return error.InvalidXml;
            const entity = raw[cursor + 1 .. end];
            if (entity.len == 0) return error.InvalidXml;
            if (std.mem.indexOfScalar(u8, entity, '&') != null) {
                return error.InvalidXml;
            }
            var encoded: [4]u8 = undefined;
            const decoded = try decodeEntity(entity, &encoded);
            if (decoded.len > maximum -| output.items.len) {
                return error.TextTooLarge;
            }
            try output.appendSlice(allocator, decoded);
            cursor = end + 1;
            continue;
        }
        const byte = raw[cursor];
        if (byte == 0 or
            (byte < 0x20 and byte != '\t' and byte != '\r' and byte != '\n'))
        {
            return error.InvalidXml;
        }
        if (output.items.len >= maximum) return error.TextTooLarge;
        try output.append(allocator, byte);
        cursor += 1;
    }
}

fn decodeEntity(entity: []const u8, encoded: *[4]u8) ParseError![]const u8 {
    if (std.mem.eql(u8, entity, "amp")) return "&";
    if (std.mem.eql(u8, entity, "lt")) return "<";
    if (std.mem.eql(u8, entity, "gt")) return ">";
    if (std.mem.eql(u8, entity, "quot")) return "\"";
    if (std.mem.eql(u8, entity, "apos")) return "'";
    if (entity[0] != '#') return error.InvalidXml;
    var codepoint: u21 = undefined;
    if (entity.len >= 2 and
        (entity[1] == 'x' or entity[1] == 'X'))
    {
        if (entity.len < 3 or entity.len > 10) return error.InvalidXml;
        codepoint = std.fmt.parseInt(u21, entity[2..], 16) catch
            return error.InvalidXml;
    } else {
        if (entity.len < 2 or entity.len > 9) return error.InvalidXml;
        codepoint = std.fmt.parseInt(u21, entity[1..], 10) catch
            return error.InvalidXml;
    }
    if (!isXmlCodepoint(codepoint)) return error.InvalidXml;
    return encodeUtf8(codepoint, encoded);
}

fn encodeUtf8(codepoint: u21, output: *[4]u8) []const u8 {
    if (codepoint <= 0x7f) {
        output[0] = @intCast(codepoint);
        return output[0..1];
    }
    if (codepoint <= 0x7ff) {
        output[0] = 0xc0 | @as(u8, @intCast(codepoint >> 6));
        output[1] = 0x80 | @as(u8, @intCast(codepoint & 0x3f));
        return output[0..2];
    }
    if (codepoint <= 0xffff) {
        output[0] = 0xe0 | @as(u8, @intCast(codepoint >> 12));
        output[1] = 0x80 | @as(u8, @intCast((codepoint >> 6) & 0x3f));
        output[2] = 0x80 | @as(u8, @intCast(codepoint & 0x3f));
        return output[0..3];
    }
    output[0] = 0xf0 | @as(u8, @intCast(codepoint >> 18));
    output[1] = 0x80 | @as(u8, @intCast((codepoint >> 12) & 0x3f));
    output[2] = 0x80 | @as(u8, @intCast((codepoint >> 6) & 0x3f));
    output[3] = 0x80 | @as(u8, @intCast(codepoint & 0x3f));
    return output[0..4];
}

fn isXmlCodepoint(codepoint: u21) bool {
    return codepoint == 0x09 or codepoint == 0x0a or
        codepoint == 0x0d or
        (codepoint >= 0x20 and codepoint <= 0xd7ff) or
        (codepoint >= 0xe000 and codepoint <= 0xfffd) or
        (codepoint >= 0x10000 and codepoint <= 0x10ffff);
}

fn isWhitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn isNameStart(byte: u8) bool {
    return (byte >= 'a' and byte <= 'z') or
        (byte >= 'A' and byte <= 'Z') or
        byte == '_' or byte == ':';
}

fn isNameCharacter(byte: u8) bool {
    return isNameStart(byte) or
        (byte >= '0' and byte <= '9') or
        byte == '-' or byte == '.';
}

pub fn writeEscaped(
    writer: *std.Io.Writer,
    text: []const u8,
) std.Io.Writer.Error!void {
    for (text) |byte| {
        switch (byte) {
            '&' => try writer.writeAll("&amp;"),
            '<' => try writer.writeAll("&lt;"),
            '>' => try writer.writeAll("&gt;"),
            '"' => try writer.writeAll("&quot;"),
            '\'' => try writer.writeAll("&apos;"),
            else => try writer.writeByte(byte),
        }
    }
}

test "XML parser resolves namespaces, attributes, entities and comments" {
    const input =
        "<?xml version=\"1.0\"?>" ++
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " ++
        "xmlns:t=\"urn:test\"><s:Body>" ++
        "<!-- ignored -->" ++
        "<t:Item name=\"A &amp; B\" flag='1'>" ++
        "  hello &lt;world&gt; &#x21;  " ++
        "<t:Child><![CDATA[raw <text>]]></t:Child>" ++
        "</t:Item></s:Body></s:Envelope>";
    var document = try Document.parse(std.testing.allocator, input);
    defer document.deinit();
    try std.testing.expect(document.root.isNamed(ns_soap12, "Envelope"));
    const body = document.root.child(ns_soap12, "Body").?;
    const item = body.child("urn:test", "Item").?;
    try std.testing.expectEqualStrings("hello <world> !", item.text);
    try std.testing.expectEqualStrings("A & B", item.attribute("name").?);
    try std.testing.expectEqualStrings("1", item.attribute("flag").?);
    const child = item.child("urn:test", "Child").?;
    try std.testing.expectEqualStrings("raw <text>", child.text);
}

test "XML parser supports default namespaces and prefix shadowing" {
    const input =
        "<Envelope xmlns=\"http://www.w3.org/2003/05/soap-envelope\">" ++
        "<Body xmlns:t=\"urn:one\"><t:Item xmlns:t=\"urn:two\"/>" ++
        "</Body></Envelope>";
    var document = try Document.parse(std.testing.allocator, input);
    defer document.deinit();
    try std.testing.expect(document.root.isNamed(ns_soap12, "Envelope"));
    const body = document.root.child(ns_soap12, "Body").?;
    try std.testing.expect(body.child("urn:one", "Item") == null);
    try std.testing.expect(body.child("urn:two", "Item") != null);
    try std.testing.expectEqualStrings("urn:one", body.resolvePrefix("t").?);
    try std.testing.expectEqualStrings(
        "urn:two",
        body.child("urn:two", "Item").?.resolvePrefix("t").?,
    );
    try std.testing.expectEqualStrings(
        ns_soap12,
        body.resolvePrefix("").?,
    );
}

test "XML parser rejects DTD, unknown entities and malformed nesting" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(
            allocator,
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///x\">]><a/>",
        ),
    );
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(allocator, "<a>&unknown;</a>"),
    );
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(allocator, "<a><b></a></b>"),
    );
    var namespaced = try Document.parse(
        allocator,
        "<a xmlns:p='urn:x'><p:b/></a>",
    );
    defer namespaced.deinit();
    try std.testing.expect(namespaced.root.child("urn:x", "b") != null);
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(allocator, "<p:a/>"),
    );
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(allocator, "<a>\xff</a>"),
    );
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(allocator, "<!-- bad -- comment --><a/>"),
    );
    try std.testing.expectError(
        error.InvalidXml,
        Document.parse(
            allocator,
            "<a xmlns:x=\"urn:n\" xmlns:y=\"urn:n\" x:k=\"1\" y:k=\"2\"/>",
        ),
    );
}

test "XML parser enforces byte, depth, node and attribute limits" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.XmlTooLarge,
        Document.parseWithLimits(
            allocator,
            "<a>12345</a>",
            .{ .max_bytes = 8 },
        ),
    );
    try std.testing.expectError(
        error.DepthTooLarge,
        Document.parseWithLimits(
            allocator,
            "<a><b/></a>",
            .{ .max_depth = 1 },
        ),
    );
    try std.testing.expectError(
        error.TooManyNodes,
        Document.parseWithLimits(
            allocator,
            "<a><b/><c/></a>",
            .{ .max_nodes = 2 },
        ),
    );
    try std.testing.expectError(
        error.TooManyAttributes,
        Document.parseWithLimits(
            allocator,
            "<a x='1' y='2'/>",
            .{ .max_attributes = 1 },
        ),
    );
    try std.testing.expectError(
        error.AttributeTooLarge,
        Document.parseWithLimits(
            allocator,
            "<abcdef/>",
            .{ .max_name_bytes = 4 },
        ),
    );
}
