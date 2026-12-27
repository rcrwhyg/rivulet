const std = @import("std");
const http = @import("http.zig");
const xml = @import("onvif_xml.zig");

pub const soap_content_type = "application/soap+xml; charset=utf-8";
pub const device_service_path = "/onvif/device_service";
pub const media_service_path = "/onvif/media_service";
pub const default_maximum_message_bytes: usize = 65_536;

pub const ws_discovery_action_probe =
    "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe";
pub const ws_discovery_action_probe_matches =
    "http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches";
pub const ws_discovery_action_hello =
    "http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello";
pub const ws_discovery_action_bye =
    "http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye";
pub const ws_discovery_to =
    "urn:schemas-xmlsoap-org:ws:2005:04:discovery";
pub const ws_addressing_anonymous =
    "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
pub const ws_discovery_rfc3986 =
    "http://schemas.xmlsoap.org/ws/2005/04/discovery/rfc3986";
pub const ws_discovery_2009_rfc3986 =
    "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/rfc3986";
pub const wsse_password_digest =
    "http://docs.oasis-open.org/wss/2004/01/" ++
    "oasis-200401-wss-username-token-profile-1.0#PasswordDigest";
pub const wsse_base64_binary_suffix = "#Base64Binary";

pub const device_service_version_major: u8 = 26;
pub const device_service_version_minor: u8 = 6;
pub const media_service_version_major: u8 = 24;
pub const media_service_version_minor: u8 = 12;

pub const Error = error{
    InvalidConfiguration,
    OutOfCapacity,
    WriteFailed,
} || std.mem.Allocator.Error;

pub const Config = struct {
    advertised_host: []const u8,
    http_port: u16,
    device_uuid: []const u8,
    device_name: []const u8 = "Rivulet",
    manufacturer: []const u8 = "Rivulet",
    model: []const u8 = "Rivulet Media Server",
    firmware_version: []const u8 = "0.1.0",
    serial_number: []const u8 = "rivulet-0001",
    hardware_id: []const u8 = "rivulet",
    location: []const u8 = "local",
    stream_uri: []const u8,
    profile_token: []const u8 = "profile_main",
    profile_name: []const u8 = "Rivulet Main",
    width: u16 = 1920,
    height: u16 = 1080,
    frame_rate: u16 = 25,
    bitrate_kbps: u32 = 4096,
    gop_length: u16 = 50,
    username: []const u8,
    password: []const u8,
    realm: []const u8 = "rivulet",
    nonce_ttl_seconds: u32 = 300,
    /// Maximum WS-Security Created clock skew and replay retention window.
    replay_ttl_seconds: u32 = 300,
    maximum_nonces: usize = 256,
    maximum_replay_records: usize = 2_048,
    maximum_message_bytes: usize = default_maximum_message_bytes,

    pub fn validate(self: *const Config) Error!void {
        if (self.http_port == 0) return error.InvalidConfiguration;
        if (self.advertised_host.len == 0 or
            self.advertised_host.len > 253 or
            !isHostNameOrAddress(self.advertised_host))
        {
            return error.InvalidConfiguration;
        }
        if (!isUuidUrn(self.device_uuid)) return error.InvalidConfiguration;
        if (!isRequiredText(self.manufacturer, 128) or
            !isRequiredText(self.model, 128) or
            !isRequiredText(self.firmware_version, 128) or
            !isRequiredText(self.serial_number, 128) or
            !isRequiredText(self.hardware_id, 128) or
            !isRequiredText(self.location, 256) or
            !isRequiredText(self.device_name, 128) or
            !isRequiredText(self.profile_name, 64))
        {
            return error.InvalidConfiguration;
        }
        if (self.stream_uri.len < 8 or self.stream_uri.len > 512 or
            !std.mem.startsWith(u8, self.stream_uri, "rtsp://") or
            !isUriText(self.stream_uri))
        {
            return error.InvalidConfiguration;
        }
        if (self.profile_token.len == 0 or
            self.profile_token.len > 64 or
            !isTokenText(self.profile_token))
        {
            return error.InvalidConfiguration;
        }
        if (self.width == 0 or self.width > 8_192 or
            self.height == 0 or self.height > 8_192 or
            self.frame_rate == 0 or self.frame_rate > 240 or
            self.bitrate_kbps == 0 or self.bitrate_kbps > 100_000 or
            self.gop_length == 0 or self.gop_length > 1_000)
        {
            return error.InvalidConfiguration;
        }
        if (self.username.len == 0 or self.username.len > 128 or
            self.password.len == 0 or self.password.len > 512 or
            self.realm.len == 0 or self.realm.len > 128 or
            !isPrintableText(self.username) or
            !isPrintableText(self.password) or
            !isPrintableText(self.realm) or
            std.mem.indexOfScalar(u8, self.realm, '"') != null or
            std.mem.indexOfScalar(u8, self.realm, '\\') != null)
        {
            return error.InvalidConfiguration;
        }
        if (self.nonce_ttl_seconds == 0 or
            self.nonce_ttl_seconds > 3_600 or
            self.replay_ttl_seconds == 0 or
            self.replay_ttl_seconds > 3_600 or
            self.maximum_nonces == 0 or
            self.maximum_nonces > 4_096 or
            self.maximum_replay_records == 0 or
            self.maximum_replay_records > 16_384 or
            self.maximum_message_bytes < 1_024 or
            self.maximum_message_bytes > default_maximum_message_bytes)
        {
            return error.InvalidConfiguration;
        }
    }
};

pub const Request = struct {
    method: http.HttpMethod,
    target: []const u8,
    content_type: []const u8 = &.{},
    authorization: []const u8 = &.{},
    body: []const u8 = &.{},
};

pub const ResponseHeader = struct {
    name: []const u8,
    value: []u8,
};

pub const Response = struct {
    status: u16,
    content_type: []const u8,
    body: []u8,
    headers: std.ArrayListUnmanaged(ResponseHeader) = .empty,

    pub fn addHeader(
        self: *Response,
        allocator: std.mem.Allocator,
        name: []const u8,
        value: []const u8,
    ) std.mem.Allocator.Error!void {
        const owned = try allocator.dupe(u8, value);
        errdefer allocator.free(owned);
        try self.headers.append(allocator, .{
            .name = name,
            .value = owned,
        });
    }

    pub fn deinit(
        self: *Response,
        allocator: std.mem.Allocator,
    ) void {
        for (self.headers.items) |header| allocator.free(header.value);
        self.headers.deinit(allocator);
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Stats = struct {
    soap_requests: u64 = 0,
    soap_responses: u64 = 0,
    discovery_probes: u64 = 0,
    discovery_matches: u64 = 0,
    discovery_ignored: u64 = 0,
    authentication_challenges: u64 = 0,
    http_digest_successes: u64 = 0,
    ws_security_successes: u64 = 0,
    authentication_failures: u64 = 0,
    replay_rejections: u64 = 0,
    get_capabilities: u64 = 0,
    get_services: u64 = 0,
    get_service_capabilities: u64 = 0,
    get_profiles: u64 = 0,
    get_stream_uri: u64 = 0,
    soap_faults: u64 = 0,
    rejected_requests: u64 = 0,
};

const NonceRecord = struct {
    value: [32]u8,
    expires_at_us: u64,
};

const ReplayRecord = struct {
    key: [32]u8,
    expires_at_us: u64,
};

const Operation = enum {
    get_capabilities,
    get_services,
    get_service_capabilities,
    get_profiles,
    get_stream_uri,
    unsupported,
    unknown,
};

const ParsedOperation = struct {
    kind: Operation,
    namespace: []const u8,
    requires_auth: bool = false,
};

const AuthState = enum {
    absent,
    verified,
    invalid,
};

const DigestFields = struct {
    username: ?[]const u8 = null,
    realm: ?[]const u8 = null,
    nonce: ?[]const u8 = null,
    uri: ?[]const u8 = null,
    response: ?[]const u8 = null,
    qop: ?[]const u8 = null,
    nc: ?[]const u8 = null,
    cnonce: ?[]const u8 = null,
    algorithm: ?[]const u8 = null,
    opaque_value: ?[]const u8 = null,
};

pub const OnvifService = struct {
    allocator: std.mem.Allocator,
    config: Config,
    random: std.Random.DefaultCsprng,
    opaque_value: [16]u8,
    app_instance_id: u32,
    app_message_number: u32 = 0,
    nonces: std.ArrayListUnmanaged(NonceRecord) = .empty,
    replays: std.ArrayListUnmanaged(ReplayRecord) = .empty,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        random_seed: [std.Random.DefaultCsprng.secret_seed_length]u8,
        app_instance_id: u32,
    ) Error!OnvifService {
        try config.validate();
        var service: OnvifService = .{
            .allocator = allocator,
            .config = config,
            .random = std.Random.DefaultCsprng.init(random_seed),
            .opaque_value = undefined,
            .app_instance_id = if (app_instance_id == 0) 1 else app_instance_id,
        };
        var opaque_random = service.random.random();
        var opaque_raw: [8]u8 = undefined;
        opaque_random.bytes(&opaque_raw);
        const opaque_hex = std.fmt.bytesToHex(opaque_raw, .lower);
        @memcpy(&service.opaque_value, &opaque_hex);
        return service;
    }

    pub fn deinit(self: *OnvifService) void {
        self.nonces.deinit(self.allocator);
        self.replays.deinit(self.allocator);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.random));
        self.* = undefined;
    }

    pub fn stats(self: *const OnvifService) Stats {
        return self.stats_state;
    }

    pub fn nextTimerDeadlineUs(self: *const OnvifService) ?u64 {
        var earliest: ?u64 = null;
        for (self.nonces.items) |nonce| {
            if (earliest == null or nonce.expires_at_us < earliest.?) {
                earliest = nonce.expires_at_us;
            }
        }
        for (self.replays.items) |replay| {
            if (earliest == null or replay.expires_at_us < earliest.?) {
                earliest = replay.expires_at_us;
            }
        }
        return earliest;
    }

    pub fn pollTimers(self: *OnvifService, now_us: u64) void {
        self.pruneNonces(now_us);
        self.pruneReplays(now_us);
    }

    pub fn handleHttp(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        request: Request,
        monotonic_us: u64,
        wall_clock_us: u64,
    ) Error!Response {
        self.pollTimers(monotonic_us);
        if (request.method != .POST) {
            self.stats_state.rejected_requests += 1;
            return self.httpError(allocator, 405, "POST");
        }
        const path = requestPath(request.target);
        const device_path = std.mem.eql(u8, path, device_service_path);
        const media_path = std.mem.eql(u8, path, media_service_path);
        if (!device_path and !media_path) {
            self.stats_state.rejected_requests += 1;
            return self.httpError(allocator, 404, "");
        }
        if (!isSoapContentType(request.content_type)) {
            self.stats_state.rejected_requests += 1;
            return self.httpError(allocator, 415, "");
        }
        if (request.body.len == 0 or
            request.body.len > self.config.maximum_message_bytes)
        {
            self.stats_state.rejected_requests += 1;
            return self.httpError(allocator, 400, "");
        }
        self.stats_state.soap_requests += 1;

        var document = xml.Document.parseWithLimits(
            allocator,
            request.body,
            .{
                .max_bytes = self.config.maximum_message_bytes,
                .max_depth = 16,
                .max_nodes = 1_024,
                .max_attributes = 32,
                .max_name_bytes = 128,
                .max_value_bytes = 4_096,
                .max_text_bytes = self.config.maximum_message_bytes,
            },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.stats_state.rejected_requests += 1;
                return self.httpError(allocator, 400, "");
            },
        };
        defer document.deinit();

        if (!document.root.isNamed(xml.ns_soap12, "Envelope")) {
            return self.soapFault(
                allocator,
                500,
                "s:VersionMismatch",
                null,
                null,
                "SOAP version mismatch",
            );
        }
        const body = document.root.child(xml.ns_soap12, "Body") orelse {
            return self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:WellFormed",
                null,
                "SOAP body missing",
            );
        };
        if (body.children.len != 1) {
            return self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:InvalidArgs",
                null,
                "SOAP body must contain one operation",
            );
        }
        const operation_node = body.children[0];
        const operation = classifyOperation(operation_node);
        if (operation.kind == .unknown) {
            return self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:UnknownAction",
                null,
                "Unknown action",
            );
        }
        if ((std.mem.eql(u8, operation.namespace, xml.ns_onvif_device) and
            !device_path) or
            (std.mem.eql(u8, operation.namespace, xml.ns_onvif_media) and
                !media_path))
        {
            return self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:UnknownAction",
                null,
                "Action is not available on this service",
            );
        }

        if (operation.requires_auth) {
            const digest_state = try self.verifyHttpDigest(
                request.authorization,
                request.target,
                monotonic_us,
            );
            if (digest_state == .invalid) {
                self.stats_state.authentication_failures += 1;
                return self.challengeResponse(allocator, monotonic_us);
            }
            const ws_state = try self.verifyWsSecurity(
                &document,
                monotonic_us,
                wall_clock_us,
            );
            if (ws_state == .invalid) {
                self.stats_state.authentication_failures += 1;
                return self.soapFault(
                    allocator,
                    400,
                    "s:Sender",
                    "ter:NotAuthorized",
                    null,
                    "Sender not Authorized",
                );
            }
            if (digest_state != .verified and ws_state != .verified) {
                return self.challengeResponse(allocator, monotonic_us);
            }
            if (digest_state == .verified) {
                self.stats_state.http_digest_successes += 1;
            }
            if (ws_state == .verified) {
                self.stats_state.ws_security_successes += 1;
            }
        }

        const response = switch (operation.kind) {
            .get_capabilities => try self.getCapabilities(
                allocator,
                operation_node,
            ),
            .get_services => try self.getServices(
                allocator,
                operation_node,
            ),
            .get_service_capabilities => try self.getServiceCapabilities(
                allocator,
                operation.namespace,
            ),
            .get_profiles => try self.getProfiles(allocator),
            .get_stream_uri => try self.getStreamUri(
                allocator,
                operation_node,
            ),
            .unsupported => try self.soapFault(
                allocator,
                500,
                "s:Receiver",
                "ter:ActionNotSupported",
                null,
                "Action not supported",
            ),
            .unknown => try self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:UnknownAction",
                null,
                "Unknown action",
            ),
        };
        self.stats_state.soap_responses += 1;
        return response;
    }

    pub fn handleDiscovery(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        datagram: []const u8,
    ) Error!?[]u8 {
        var document = xml.Document.parseWithLimits(
            allocator,
            datagram,
            .{
                .max_bytes = self.config.maximum_message_bytes,
                .max_depth = 16,
                .max_nodes = 1_024,
                .max_attributes = 32,
                .max_name_bytes = 128,
                .max_value_bytes = 4_096,
                .max_text_bytes = self.config.maximum_message_bytes,
            },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.stats_state.discovery_ignored += 1;
                return null;
            },
        };
        defer document.deinit();
        if (!document.root.isNamed(xml.ns_soap12, "Envelope")) {
            self.stats_state.discovery_ignored += 1;
            return null;
        }

        const header = document.root.child(xml.ns_soap12, "Header") orelse {
            self.stats_state.discovery_ignored += 1;
            return null;
        };
        const action = header.child(xml.ns_ws_addr, "Action") orelse {
            self.stats_state.discovery_ignored += 1;
            return null;
        };
        if (!std.mem.eql(
            u8,
            action.text,
            ws_discovery_action_probe,
        )) {
            self.stats_state.discovery_ignored += 1;
            return null;
        }
        const body = document.root.child(xml.ns_soap12, "Body") orelse {
            self.stats_state.discovery_ignored += 1;
            return null;
        };
        const probe = body.child(xml.ns_ws_discovery, "Probe") orelse
            body.child(xml.ns_onvif_network, "Probe") orelse
            {
                self.stats_state.discovery_ignored += 1;
                return null;
            };
        const match_by = probe.child(xml.ns_ws_discovery, "MatchBy") orelse
            probe.child(xml.ns_onvif_network, "MatchBy");
        if (match_by) |value| {
            if (!isSupportedMatchingRule(value.text)) {
                self.stats_state.discovery_ignored += 1;
                return null;
            }
        }
        const types = probe.child(xml.ns_ws_discovery, "Types") orelse
            probe.child(xml.ns_onvif_network, "Types");
        if (!typesMatch(types)) {
            self.stats_state.discovery_ignored += 1;
            return null;
        }
        const scopes = try self.buildScopes(allocator);
        defer allocator.free(scopes);
        const probe_scopes = probe.child(xml.ns_ws_discovery, "Scopes") orelse
            probe.child(xml.ns_onvif_network, "Scopes");
        if (!scopesMatch(scopes, probe_scopes)) {
            self.stats_state.discovery_ignored += 1;
            return null;
        }

        var probe_message_id: ?[]const u8 = null;
        if (header.child(xml.ns_ws_addr, "MessageID")) |message_id| {
            if (message_id.text.len == 0 or
                message_id.text.len > 256 or
                !isPrintableText(message_id.text))
            {
                self.stats_state.discovery_ignored += 1;
                return null;
            }
            probe_message_id = message_id.text;
        }
        self.stats_state.discovery_probes += 1;
        const response = try self.buildProbeMatches(
            allocator,
            probe_message_id,
            scopes,
        );
        self.stats_state.discovery_matches += 1;
        return response;
    }

    pub fn buildHello(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error![]u8 {
        const scopes = try self.buildScopes(allocator);
        defer allocator.free(scopes);
        var message_id: [45]u8 = undefined;
        self.formatUuidUrn(&message_id);
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Header><a:Action s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_discovery_action_hello);
        try writeAll(writer, "</a:Action><a:MessageID>");
        try writeAll(writer, &message_id);
        try writeAll(writer, "</a:MessageID><a:To s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_discovery_to);
        try writeAll(writer, "</a:To>");
        try self.writeAppSequence(writer);
        try writeAll(writer, "</s:Header><s:Body><d:Hello>");
        try writeEndpointReference(writer, self.config.device_uuid);
        try writeTypesElement(writer);
        try writeScopesElement(writer, scopes);
        try writeAll(writer, "<d:XAddrs>");
        try self.writeHttpUri(writer, device_service_path);
        try writeAll(writer, "</d:XAddrs><d:MetadataVersion>1</d:MetadataVersion>");
        try writeAll(writer, "</d:Hello></s:Body></s:Envelope>");
        return output.toOwnedSlice() catch error.OutOfMemory;
    }

    pub fn buildBye(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error![]u8 {
        var message_id: [45]u8 = undefined;
        self.formatUuidUrn(&message_id);
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Header><a:Action s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_discovery_action_bye);
        try writeAll(writer, "</a:Action><a:MessageID>");
        try writeAll(writer, &message_id);
        try writeAll(writer, "</a:MessageID><a:To s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_discovery_to);
        try writeAll(writer, "</a:To>");
        try self.writeAppSequence(writer);
        try writeAll(writer, "</s:Header><s:Body><d:Bye>");
        try writeEndpointReference(writer, self.config.device_uuid);
        try writeAll(writer, "</d:Bye></s:Body></s:Envelope>");
        return output.toOwnedSlice() catch error.OutOfMemory;
    }

    fn buildProbeMatches(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        probe_message_id: ?[]const u8,
        scopes: []const u8,
    ) Error![]u8 {
        var message_id: [45]u8 = undefined;
        self.formatUuidUrn(&message_id);
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Header><a:Action s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_discovery_action_probe_matches);
        try writeAll(writer, "</a:Action><a:MessageID>");
        try writeAll(writer, &message_id);
        try writeAll(writer, "</a:MessageID>");
        if (probe_message_id) |value| {
            try writeAll(writer, "<a:RelatesTo>");
            try writeXmlEscaped(writer, value);
            try writeAll(writer, "</a:RelatesTo>");
        }
        try writeAll(writer, "<a:To s:mustUnderstand=\"1\">");
        try writeAll(writer, ws_addressing_anonymous);
        try writeAll(writer, "</a:To>");
        try self.writeAppSequence(writer);
        try writeAll(writer, "</s:Header><s:Body><d:ProbeMatches>");
        try writeAll(writer, "<d:ProbeMatch>");
        try writeEndpointReference(writer, self.config.device_uuid);
        try writeTypesElement(writer);
        try writeScopesElement(writer, scopes);
        try writeAll(writer, "<d:XAddrs>");
        try self.writeHttpUri(writer, device_service_path);
        try writeAll(writer, "</d:XAddrs>");
        try writeAll(writer, "<d:MetadataVersion>1</d:MetadataVersion>");
        try writeAll(writer, "</d:ProbeMatch></d:ProbeMatches>");
        try writeAll(writer, "</s:Body></s:Envelope>");
        return output.toOwnedSlice() catch error.OutOfMemory;
    }

    fn writeAppSequence(
        self: *OnvifService,
        writer: *std.Io.Writer,
    ) std.mem.Allocator.Error!void {
        self.app_message_number +%= 1;
        if (self.app_message_number == 0) self.app_message_number = 1;
        try writeAll(writer, "<d:AppSequence InstanceId=\"");
        try writeUnsigned(writer, self.app_instance_id);
        try writeAll(writer, "\" MessageNumber=\"");
        try writeUnsigned(writer, self.app_message_number);
        try writeAll(writer, "\"/>");
    }

    fn buildScopes(
        self: *const OnvifService,
        allocator: std.mem.Allocator,
    ) Error![]u8 {
        var output: std.ArrayListUnmanaged(u8) = .empty;
        errdefer output.deinit(allocator);
        try appendScope(
            &output,
            allocator,
            "onvif://www.onvif.org/Profile/Streaming",
        );
        try appendScope(
            &output,
            allocator,
            "onvif://www.onvif.org/type/NetworkVideoTransmitter",
        );
        try appendScope(
            &output,
            allocator,
            "onvif://www.onvif.org/type/video_encoder",
        );
        try appendScopePart(
            &output,
            allocator,
            "onvif://www.onvif.org/hardware/",
            self.config.hardware_id,
        );
        try appendScopePart(
            &output,
            allocator,
            "onvif://www.onvif.org/name/",
            self.config.device_name,
        );
        try appendScopePart(
            &output,
            allocator,
            "onvif://www.onvif.org/location/",
            self.config.location,
        );
        return output.toOwnedSlice(allocator);
    }

    fn writeHttpUri(
        self: *const OnvifService,
        writer: *std.Io.Writer,
        path: []const u8,
    ) std.mem.Allocator.Error!void {
        try writeAll(writer, "http://");
        if (std.mem.indexOfScalar(u8, self.config.advertised_host, ':') !=
            null)
        {
            try writeAll(writer, "[");
            try writeAll(writer, self.config.advertised_host);
            try writeAll(writer, "]");
        } else {
            try writeAll(writer, self.config.advertised_host);
        }
        var port_buffer: [8]u8 = undefined;
        const port_text = std.fmt.bufPrint(
            &port_buffer,
            ":{d}",
            .{self.config.http_port},
        ) catch return error.OutOfMemory;
        try writeAll(writer, port_text);
        try writeAll(writer, path);
    }

    fn formatUuidUrn(
        self: *OnvifService,
        output: *[45]u8,
    ) void {
        var random = self.random.random();
        var raw: [16]u8 = undefined;
        random.bytes(&raw);
        raw[6] = (raw[6] & 0x0f) | 0x40;
        raw[8] = (raw[8] & 0x3f) | 0x80;
        const hex = std.fmt.bytesToHex(raw, .lower);
        @memcpy(output[0..9], "urn:uuid:");
        @memcpy(output[9..13], hex[0..4]);
        output[13] = '-';
        @memcpy(output[14..18], hex[4..8]);
        output[18] = '-';
        @memcpy(output[19..23], hex[8..12]);
        output[23] = '-';
        @memcpy(output[24..28], hex[12..16]);
        output[28] = '-';
        @memcpy(output[29..41], hex[16..28]);
        @memcpy(output[41..45], hex[28..32]);
    }

    fn challengeResponse(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!Response {
        const nonce = try self.issueNonce(now_us);
        const body = try allocator.dupe(u8, &.{});
        errdefer allocator.free(body);
        var response: Response = .{
            .status = 401,
            .content_type = "",
            .body = body,
        };
        errdefer response.deinit(allocator);

        const md5_header = try allocator.print(
            "Digest realm=\"{s}\", qop=\"auth\", algorithm=MD5, " ++
                "nonce=\"{s}\", opaque=\"{s}\"",
            .{ self.config.realm, nonce[0..], self.opaque_value[0..] },
        );
        defer allocator.free(md5_header);
        try response.addHeader(
            allocator,
            "WWW-Authenticate",
            md5_header,
        );

        const sha256_header = try allocator.print(
            "Digest realm=\"{s}\", qop=\"auth\", " ++
                "algorithm=SHA-256, nonce=\"{s}\", opaque=\"{s}\"",
            .{ self.config.realm, nonce[0..], self.opaque_value[0..] },
        );
        defer allocator.free(sha256_header);
        try response.addHeader(
            allocator,
            "WWW-Authenticate",
            sha256_header,
        );
        self.stats_state.authentication_challenges += 1;
        return response;
    }

    fn issueNonce(
        self: *OnvifService,
        now_us: u64,
    ) Error![32]u8 {
        self.pruneNonces(now_us);
        if (self.nonces.items.len >= self.config.maximum_nonces) {
            _ = self.nonces.orderedRemove(0);
        }
        var random = self.random.random();
        var raw: [16]u8 = undefined;
        random.bytes(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        var value: [32]u8 = undefined;
        @memcpy(&value, &hex);
        const ttl_us = std.math.mul(
            u64,
            self.config.nonce_ttl_seconds,
            std.time.us_per_s,
        ) catch std.math.maxInt(u64);
        try self.nonces.append(self.allocator, .{
            .value = value,
            .expires_at_us = now_us +| ttl_us,
        });
        return value;
    }

    fn verifyHttpDigest(
        self: *OnvifService,
        authorization: []const u8,
        target: []const u8,
        now_us: u64,
    ) Error!AuthState {
        if (authorization.len == 0) return .absent;
        const fields = parseDigestAuthorization(authorization) orelse {
            return .invalid;
        };
        const username_raw = fields.username orelse return .invalid;
        var username_buffer: [256]u8 = undefined;
        const username = unescapeDigestValue(
            username_raw,
            &username_buffer,
        ) orelse return .invalid;
        const realm = fields.realm orelse return .invalid;
        const nonce = fields.nonce orelse return .invalid;
        const uri = fields.uri orelse return .invalid;
        const response_hex = fields.response orelse return .invalid;
        const qop = fields.qop orelse return .invalid;
        const nc = fields.nc orelse return .invalid;
        const cnonce = fields.cnonce orelse return .invalid;
        if (!std.mem.eql(u8, username, self.config.username) or
            !std.mem.eql(u8, realm, self.config.realm) or
            !std.mem.eql(u8, uri, target) or
            !std.ascii.eqlIgnoreCase(qop, "auth") or
            !isDigestToken(cnonce) or
            !isValidNonceCount(nc))
        {
            return .invalid;
        }
        if (fields.opaque_value) |value| {
            if (!std.mem.eql(u8, value, self.opaque_value[0..])) {
                return .invalid;
            }
        }
        var nonce_valid = false;
        for (self.nonces.items) |record| {
            if (record.expires_at_us > now_us and
                std.mem.eql(u8, &record.value, nonce))
            {
                nonce_valid = true;
                break;
            }
        }
        if (!nonce_valid) return .invalid;

        var algorithm: DigestAlgorithm = .md5;
        if (fields.algorithm) |value| {
            if (std.ascii.eqlIgnoreCase(value, "MD5")) {
                algorithm = .md5;
            } else if (std.ascii.eqlIgnoreCase(value, "SHA-256")) {
                algorithm = .sha256;
            } else {
                return .invalid;
            }
        }
        const valid = switch (algorithm) {
            .md5 => verifyDigestMd5(
                username,
                realm,
                self.config.password,
                "POST",
                uri,
                nonce,
                nc,
                cnonce,
                qop,
                response_hex,
            ),
            .sha256 => verifyDigestSha256(
                username,
                realm,
                self.config.password,
                "POST",
                uri,
                nonce,
                nc,
                cnonce,
                qop,
                response_hex,
            ),
        };
        if (!valid) return .invalid;

        const replay_key = digestReplayKey(
            nonce,
            username,
            cnonce,
            nc,
        );
        if (!try self.recordReplay(
            replay_key,
            now_us,
            self.replayTtlUs(),
        )) {
            self.stats_state.replay_rejections += 1;
            return .invalid;
        }
        return .verified;
    }

    fn verifyWsSecurity(
        self: *OnvifService,
        document: *const xml.Document,
        monotonic_us: u64,
        wall_clock_us: u64,
    ) Error!AuthState {
        const header = document.root.child(xml.ns_soap12, "Header") orelse
            return .absent;
        const security = header.child(xml.ns_wsse, "Security") orelse
            return .absent;
        const token = security.child(xml.ns_wsse, "UsernameToken") orelse
            return .invalid;
        const username_node = token.child(xml.ns_wsse, "Username") orelse
            return .invalid;
        const password_node = token.child(xml.ns_wsse, "Password") orelse
            return .invalid;
        const nonce_node = token.child(xml.ns_wsse, "Nonce") orelse
            return .invalid;
        const created_node = token.child(xml.ns_wsu, "Created") orelse
            return .invalid;
        if (!std.mem.eql(
            u8,
            username_node.text,
            self.config.username,
        )) {
            return .invalid;
        }
        const password_type = password_node.attribute("Type") orelse
            return .invalid;
        if (!std.mem.eql(u8, password_type, wsse_password_digest)) {
            return .invalid;
        }
        if (nonce_node.attribute("EncodingType")) |encoding| {
            if (!std.mem.endsWith(
                u8,
                encoding,
                wsse_base64_binary_suffix,
            )) {
                return .invalid;
            }
        }
        const created_us = parseUtcTimestampUs(created_node.text) orelse
            return .invalid;
        const skew_us = self.replayTtlUs();
        if ((created_us >= wall_clock_us and
            created_us - wall_clock_us > skew_us) or
            (wall_clock_us > created_us and
                wall_clock_us - created_us > skew_us))
        {
            return .invalid;
        }
        var nonce_raw: [256]u8 = undefined;
        const nonce_len = decodeBase64Flexible(
            nonce_raw[0..],
            nonce_node.text,
        ) catch return .invalid;
        if (nonce_len == 0) return .invalid;
        var digest_raw: [64]u8 = undefined;
        const digest_len = decodeBase64Flexible(
            digest_raw[0..],
            password_node.text,
        ) catch return .invalid;
        if (digest_len != 20) return .invalid;
        var hasher = std.crypto.hash.Sha1.init(.{});
        hasher.update(nonce_raw[0..nonce_len]);
        hasher.update(created_node.text);
        hasher.update(self.config.password);
        var expected: [20]u8 = undefined;
        hasher.final(&expected);
        var provided: [20]u8 = undefined;
        @memcpy(&provided, digest_raw[0..20]);
        if (!std.crypto.timing_safe.eql([20]u8, expected, provided)) {
            return .invalid;
        }
        const replay_key = wsSecurityReplayKey(
            nonce_raw[0..nonce_len],
            created_node.text,
            self.config.username,
        );
        const created_expiry_us = created_us +| skew_us;
        const remaining_us = created_expiry_us -| wall_clock_us;
        const retention_us = @max(skew_us, remaining_us);
        if (!try self.recordReplay(
            replay_key,
            monotonic_us,
            retention_us,
        )) {
            self.stats_state.replay_rejections += 1;
            return .invalid;
        }
        return .verified;
    }

    fn replayTtlUs(self: *const OnvifService) u64 {
        return std.math.mul(
            u64,
            self.config.replay_ttl_seconds,
            std.time.us_per_s,
        ) catch std.math.maxInt(u64);
    }

    fn recordReplay(
        self: *OnvifService,
        key: [32]u8,
        now_us: u64,
        ttl_us: u64,
    ) Error!bool {
        self.pruneReplays(now_us);
        for (self.replays.items) |record| {
            if (std.crypto.timing_safe.eql([32]u8, record.key, key)) {
                return false;
            }
        }
        if (self.replays.items.len >= self.config.maximum_replay_records) {
            return false;
        }
        try self.replays.append(self.allocator, .{
            .key = key,
            .expires_at_us = now_us +| ttl_us,
        });
        return true;
    }

    fn pruneNonces(self: *OnvifService, now_us: u64) void {
        var keep: usize = 0;
        for (self.nonces.items) |record| {
            if (record.expires_at_us <= now_us) continue;
            self.nonces.items[keep] = record;
            keep += 1;
        }
        self.nonces.items.len = keep;
    }

    fn pruneReplays(self: *OnvifService, now_us: u64) void {
        var keep: usize = 0;
        for (self.replays.items) |record| {
            if (record.expires_at_us <= now_us) continue;
            self.replays.items[keep] = record;
            keep += 1;
        }
        self.replays.items.len = keep;
    }

    fn httpError(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        status: u16,
        allow: []const u8,
    ) Error!Response {
        _ = self;
        const body = try allocator.dupe(u8, &.{});
        errdefer allocator.free(body);
        var response: Response = .{
            .status = status,
            .content_type = "",
            .body = body,
        };
        errdefer response.deinit(allocator);
        if (allow.len != 0) {
            try response.addHeader(allocator, "Allow", allow);
        }
        return response;
    }

    fn getCapabilities(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        operation: *const xml.Node,
    ) Error!Response {
        var include_device = false;
        var include_media = false;
        var saw_category = false;
        for (operation.children) |child| {
            if (!child.isNamed(xml.ns_onvif_device, "Category")) continue;
            saw_category = true;
            if (std.mem.eql(u8, child.text, "All")) {
                include_device = true;
                include_media = true;
            } else if (std.mem.eql(u8, child.text, "Device")) {
                include_device = true;
            } else if (std.mem.eql(u8, child.text, "Media")) {
                include_media = true;
            } else {
                return self.noSuchServiceFault(allocator);
            }
        }
        if (!saw_category) {
            include_device = true;
            include_media = true;
        }
        if (!include_device and !include_media) {
            return self.noSuchServiceFault(allocator);
        }
        self.stats_state.get_capabilities += 1;
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Body><tds:GetCapabilitiesResponse>");
        try writeAll(writer, "<tds:Capabilities>");
        if (include_device) {
            try writeAll(writer, "<tt:Device><tt:XAddr>");
            try self.writeHttpUri(writer, device_service_path);
            try writeAll(writer, "</tt:XAddr></tt:Device>");
        }
        if (include_media) {
            try writeAll(writer, "<tt:Media><tt:XAddr>");
            try self.writeHttpUri(writer, media_service_path);
            try writeAll(
                writer,
                "</tt:XAddr><tt:StreamingCapabilities>" ++
                    "<tt:RTPMulticast>false</tt:RTPMulticast>" ++
                    "<tt:RTP_TCP>false</tt:RTP_TCP>" ++
                    "<tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>" ++
                    "</tt:StreamingCapabilities></tt:Media>",
            );
        }
        try writeAll(writer, "</tds:Capabilities></tds:GetCapabilitiesResponse>");
        try writeAll(writer, "</s:Body></s:Envelope>");
        return self.soapResponse(
            output.toOwnedSlice() catch return error.OutOfMemory,
        );
    }

    fn getServices(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        operation: *const xml.Node,
    ) Error!Response {
        const include_node = operation.child(
            xml.ns_onvif_device,
            "IncludeCapability",
        ) orelse return self.invalidArgsFault(allocator);
        const include_capabilities = parseXmlBoolean(
            include_node.text,
        ) orelse
            return self.invalidArgsFault(allocator);
        self.stats_state.get_services += 1;
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Body><tds:GetServicesResponse>");
        try writeAll(writer, "<tds:Service><tds:Namespace>");
        try writeAll(writer, xml.ns_onvif_device);
        try writeAll(writer, "</tds:Namespace><tds:XAddr>");
        try self.writeHttpUri(writer, device_service_path);
        try writeAll(writer, "</tds:XAddr>");
        if (include_capabilities) {
            try writeAll(writer, "<tds:Capabilities>");
            try writeDeviceServiceCapabilities(writer);
            try writeAll(writer, "</tds:Capabilities>");
        }
        try writeOnvifVersion(
            writer,
            device_service_version_major,
            device_service_version_minor,
        );
        try writeAll(writer, "</tds:Service>");
        try writeAll(writer, "<tds:Service><tds:Namespace>");
        try writeAll(writer, xml.ns_onvif_media);
        try writeAll(writer, "</tds:Namespace><tds:XAddr>");
        try self.writeHttpUri(writer, media_service_path);
        try writeAll(writer, "</tds:XAddr>");
        if (include_capabilities) {
            try writeAll(writer, "<tds:Capabilities>");
            try writeMediaServiceCapabilities(writer);
            try writeAll(writer, "</tds:Capabilities>");
        }
        try writeOnvifVersion(
            writer,
            media_service_version_major,
            media_service_version_minor,
        );
        try writeAll(writer, "</tds:Service>");
        try writeAll(writer, "</tds:GetServicesResponse></s:Body></s:Envelope>");
        return self.soapResponse(
            output.toOwnedSlice() catch return error.OutOfMemory,
        );
    }

    fn getServiceCapabilities(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        namespace: []const u8,
    ) Error!Response {
        self.stats_state.get_service_capabilities += 1;
        const device_service = std.mem.eql(
            u8,
            namespace,
            xml.ns_onvif_device,
        );
        const media_service = std.mem.eql(
            u8,
            namespace,
            xml.ns_onvif_media,
        );
        if (!device_service and !media_service) {
            return self.soapFault(
                allocator,
                500,
                "s:Receiver",
                "ter:ActionNotSupported",
                null,
                "Action not supported",
            );
        }
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Body>");
        if (device_service) {
            try writeAll(
                writer,
                "<tds:GetServiceCapabilitiesResponse>",
            );
            try writeDeviceServiceCapabilities(writer);
            try writeAll(
                writer,
                "</tds:GetServiceCapabilitiesResponse>",
            );
        } else {
            try writeAll(
                writer,
                "<trt:GetServiceCapabilitiesResponse>",
            );
            try writeMediaServiceCapabilities(writer);
            try writeAll(
                writer,
                "</trt:GetServiceCapabilitiesResponse>",
            );
        }
        try writeAll(writer, "</s:Body></s:Envelope>");
        return self.soapResponse(
            output.toOwnedSlice() catch return error.OutOfMemory,
        );
    }

    fn noSuchServiceFault(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error!Response {
        return self.soapFault(
            allocator,
            500,
            "s:Receiver",
            "ter:ActionNotSupported",
            "ter:NoSuchService",
            "The requested service category is not supported",
        );
    }

    fn getProfiles(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error!Response {
        self.stats_state.get_profiles += 1;
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Body><trt:GetProfilesResponse>");
        try writeAll(writer, "<trt:Profiles token=\"");
        try writeXmlEscaped(writer, self.config.profile_token);
        try writeAll(writer, "\" fixed=\"true\"><tt:Name>");
        try writeXmlEscaped(writer, self.config.profile_name);
        try writeAll(writer, "</tt:Name>");
        try writeAll(
            writer,
            "<tt:VideoSourceConfiguration token=" ++
                "\"video_source_config\"><tt:Name>Video Source</tt:Name>" ++
                "<tt:UseCount>1</tt:UseCount>" ++
                "<tt:SourceToken>video_source</tt:SourceToken>" ++
                "<tt:Bounds x=\"0\" y=\"0\" width=\"",
        );
        try writeUnsigned(writer, self.config.width);
        try writeAll(writer, "\" height=\"");
        try writeUnsigned(writer, self.config.height);
        try writeAll(
            writer,
            "\"/></tt:VideoSourceConfiguration>" ++
                "<tt:VideoEncoderConfiguration token=" ++
                "\"video_encoder_config\"><tt:Name>H264</tt:Name>" ++
                "<tt:UseCount>1</tt:UseCount><tt:Encoding>H264</tt:Encoding>" ++
                "<tt:Resolution><tt:Width>",
        );
        try writeUnsigned(writer, self.config.width);
        try writeAll(writer, "</tt:Width><tt:Height>");
        try writeUnsigned(writer, self.config.height);
        try writeAll(
            writer,
            "</tt:Height></tt:Resolution><tt:Quality>5</tt:Quality>" ++
                "<tt:RateControl><tt:FrameRateLimit>",
        );
        try writeUnsigned(writer, self.config.frame_rate);
        try writeAll(writer, "</tt:FrameRateLimit><tt:EncodingInterval>1");
        try writeAll(writer, "</tt:EncodingInterval><tt:BitrateLimit>");
        try writeUnsigned(writer, self.config.bitrate_kbps);
        try writeAll(
            writer,
            "</tt:BitrateLimit></tt:RateControl><tt:H264><tt:GovLength>",
        );
        try writeUnsigned(writer, self.config.gop_length);
        try writeAll(
            writer,
            "</tt:GovLength><tt:H264Profile>Main</tt:H264Profile>" ++
                "</tt:H264><tt:Multicast><tt:Address><tt:Type>IPv4" ++
                "</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address>" ++
                "</tt:Address><tt:Port>0</tt:Port><tt:TTL>1</tt:TTL>" ++
                "<tt:AutoStart>false</tt:AutoStart></tt:Multicast>" ++
                "<tt:SessionTimeout>PT60S</tt:SessionTimeout>" ++
                "</tt:VideoEncoderConfiguration></trt:Profiles>" ++
                "</trt:GetProfilesResponse></s:Body></s:Envelope>",
        );
        return self.soapResponse(
            output.toOwnedSlice() catch return error.OutOfMemory,
        );
    }

    fn getStreamUri(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        operation: *const xml.Node,
    ) Error!Response {
        const stream_setup_node = operation.child(
            xml.ns_onvif_media,
            "StreamSetup",
        ) orelse return self.invalidArgsFault(allocator);
        const profile_token_node = operation.child(
            xml.ns_onvif_media,
            "ProfileToken",
        ) orelse return self.invalidArgsFault(allocator);
        const stream_node = stream_setup_node.child(
            xml.ns_onvif_schema,
            "Stream",
        ) orelse return self.invalidArgsFault(allocator);
        const transport_node = stream_setup_node.child(
            xml.ns_onvif_schema,
            "Transport",
        ) orelse return self.invalidArgsFault(allocator);
        const protocol_node = transport_node.child(
            xml.ns_onvif_schema,
            "Protocol",
        ) orelse return self.invalidArgsFault(allocator);
        if (transport_node.child(xml.ns_onvif_schema, "Tunnel") != null) {
            return self.invalidStreamSetupFault(allocator);
        }
        if (!std.mem.eql(
            u8,
            profile_token_node.text,
            self.config.profile_token,
        )) {
            return self.soapFault(
                allocator,
                500,
                "s:Sender",
                "ter:InvalidArgVal",
                "ter:NoProfile",
                "The requested profile does not exist",
            );
        }
        const supported = std.mem.eql(
            u8,
            stream_node.text,
            "RTP-Unicast",
        ) and (std.mem.eql(u8, protocol_node.text, "RTSP") or
            std.mem.eql(u8, protocol_node.text, "UDP"));
        if (!supported) {
            return self.invalidStreamSetupFault(allocator);
        }
        self.stats_state.get_stream_uri += 1;
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(
            writer,
            "<s:Body><trt:GetStreamUriResponse><trt:MediaUri>" ++
                "<tt:Uri>",
        );
        try writeXmlEscaped(writer, self.config.stream_uri);
        try writeAll(
            writer,
            "</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>" ++
                "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>" ++
                "<tt:Timeout>PT0S</tt:Timeout></trt:MediaUri>" ++
                "</trt:GetStreamUriResponse></s:Body></s:Envelope>",
        );
        return self.soapResponse(
            output.toOwnedSlice() catch return error.OutOfMemory,
        );
    }

    fn invalidStreamSetupFault(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error!Response {
        return self.soapFault(
            allocator,
            500,
            "s:Sender",
            "ter:InvalidArgVal",
            "ter:InvalidStreamSetup",
            "StreamType or Transport is not supported",
        );
    }

    fn invalidArgsFault(
        self: *OnvifService,
        allocator: std.mem.Allocator,
    ) Error!Response {
        return self.soapFault(
            allocator,
            500,
            "s:Sender",
            "ter:InvalidArgs",
            null,
            "Invalid arguments",
        );
    }

    fn soapResponse(
        self: *OnvifService,
        body: []u8,
    ) Response {
        _ = self;
        return .{
            .status = 200,
            .content_type = soap_content_type,
            .body = body,
        };
    }

    fn soapFault(
        self: *OnvifService,
        allocator: std.mem.Allocator,
        status: u16,
        code: []const u8,
        subcode: ?[]const u8,
        nested_subcode: ?[]const u8,
        reason: []const u8,
    ) Error!Response {
        self.stats_state.soap_faults += 1;
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writeAll(writer, envelope_open);
        try writeAll(writer, "<s:Body><s:Fault><s:Code><s:Value>");
        try writeAll(writer, code);
        try writeAll(writer, "</s:Value>");
        if (subcode) |value| {
            try writeAll(writer, "<s:Subcode><s:Value>");
            try writeAll(writer, value);
            try writeAll(writer, "</s:Value>");
            if (nested_subcode) |nested| {
                try writeAll(writer, "<s:Subcode><s:Value>");
                try writeAll(writer, nested);
                try writeAll(writer, "</s:Value></s:Subcode>");
            }
            try writeAll(writer, "</s:Subcode>");
        }
        try writeAll(writer, "</s:Code><s:Reason><s:Text xml:lang=\"en\">");
        try writeXmlEscaped(writer, reason);
        try writeAll(writer, "</s:Text></s:Reason><s:Node>");
        try writeAll(
            writer,
            "http://www.w3.org/2003/05/soap-envelope/node/ultimateReceiver",
        );
        try writeAll(writer, "</s:Node><s:Role>");
        try writeAll(
            writer,
            "http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver",
        );
        try writeAll(writer, "</s:Role></s:Fault></s:Body></s:Envelope>");
        return .{
            .status = status,
            .content_type = soap_content_type,
            .body = output.toOwnedSlice() catch return error.OutOfMemory,
        };
    }
};

const envelope_open =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
    "<s:Envelope xmlns:s=\"" ++ xml.ns_soap12 ++ "\" " ++
    "xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\" " ++
    "xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\" " ++
    "xmlns:tt=\"" ++ xml.ns_onvif_schema ++ "\" " ++
    "xmlns:ter=\"" ++ xml.ns_onvif_error ++ "\" " ++
    "xmlns:a=\"" ++ xml.ns_ws_addr ++ "\" " ++
    "xmlns:d=\"" ++ xml.ns_ws_discovery ++ "\" " ++
    "xmlns:dn=\"" ++ xml.ns_onvif_network ++ "\">";

const DigestAlgorithm = enum {
    md5,
    sha256,
};

fn writeAll(
    writer: *std.Io.Writer,
    text: []const u8,
) std.mem.Allocator.Error!void {
    writer.writeAll(text) catch return error.OutOfMemory;
}

fn writeXmlEscaped(
    writer: *std.Io.Writer,
    text: []const u8,
) std.mem.Allocator.Error!void {
    xml.writeEscaped(writer, text) catch return error.OutOfMemory;
}

fn writeUnsigned(
    writer: *std.Io.Writer,
    value: anytype,
) std.mem.Allocator.Error!void {
    writer.print("{d}", .{value}) catch return error.OutOfMemory;
}

fn writeEndpointReference(
    writer: *std.Io.Writer,
    uuid: []const u8,
) std.mem.Allocator.Error!void {
    try writeAll(writer, "<a:EndpointReference><a:Address>");
    try writeXmlEscaped(writer, uuid);
    try writeAll(writer, "</a:Address></a:EndpointReference>");
}

fn writeDeviceServiceCapabilities(
    writer: *std.Io.Writer,
) std.mem.Allocator.Error!void {
    try writeAll(
        writer,
        "<tds:Capabilities><tds:Network/>" ++
            "<tds:Security HttpDigest=\"true\" UsernameToken=\"true\" " ++
            "HashingAlgorithms=\"MD5 SHA-256\"/>" ++
            "<tds:System DiscoveryResolve=\"false\" " ++
            "DiscoveryBye=\"true\"/></tds:Capabilities>",
    );
}

fn writeMediaServiceCapabilities(
    writer: *std.Io.Writer,
) std.mem.Allocator.Error!void {
    try writeAll(
        writer,
        "<trt:Capabilities>" ++
            "<trt:ProfileCapabilities MaximumNumberOfProfiles=\"1\"/>" ++
            "<trt:StreamingCapabilities RTPMulticast=\"false\" " ++
            "RTP_TCP=\"false\" RTP_RTSP_TCP=\"true\"/>" ++
            "</trt:Capabilities>",
    );
}

fn writeOnvifVersion(
    writer: *std.Io.Writer,
    major: u8,
    minor: u8,
) std.mem.Allocator.Error!void {
    try writeAll(writer, "<tds:Version><tt:Major>");
    try writeUnsigned(writer, major);
    try writeAll(writer, "</tt:Major><tt:Minor>");
    if (minor < 10) try writeAll(writer, "0");
    try writeUnsigned(writer, minor);
    try writeAll(writer, "</tt:Minor></tds:Version>");
}

fn writeTypesElement(writer: *std.Io.Writer) std.mem.Allocator.Error!void {
    try writeAll(
        writer,
        "<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>",
    );
}

fn writeScopesElement(
    writer: *std.Io.Writer,
    scopes: []const u8,
) std.mem.Allocator.Error!void {
    try writeAll(writer, "<d:Scopes>");
    try writeXmlEscaped(writer, scopes);
    try writeAll(writer, "</d:Scopes>");
}

fn requestPath(target: []const u8) []const u8 {
    const query = std.mem.indexOfScalar(u8, target, '?') orelse target.len;
    return target[0..query];
}

fn isSoapContentType(content_type: []const u8) bool {
    if (content_type.len == 0) return false;
    const semicolon = std.mem.indexOfScalar(
        u8,
        content_type,
        ';',
    ) orelse content_type.len;
    const media_type = std.mem.trim(
        u8,
        content_type[0..semicolon],
        " \t",
    );
    return std.ascii.eqlIgnoreCase(media_type, "application/soap+xml") or
        std.ascii.eqlIgnoreCase(media_type, "text/xml");
}

fn classifyOperation(node: *const xml.Node) ParsedOperation {
    if (std.mem.eql(u8, node.namespace, xml.ns_onvif_device)) {
        if (std.mem.eql(u8, node.local_name, "GetCapabilities")) {
            return .{ .kind = .get_capabilities, .namespace = node.namespace };
        }
        if (std.mem.eql(u8, node.local_name, "GetServices")) {
            return .{ .kind = .get_services, .namespace = node.namespace };
        }
        if (std.mem.eql(u8, node.local_name, "GetServiceCapabilities")) {
            return .{
                .kind = .get_service_capabilities,
                .namespace = node.namespace,
            };
        }
        return .{ .kind = .unsupported, .namespace = node.namespace };
    }
    if (std.mem.eql(u8, node.namespace, xml.ns_onvif_media)) {
        if (std.mem.eql(u8, node.local_name, "GetProfiles")) {
            return .{
                .kind = .get_profiles,
                .namespace = node.namespace,
                .requires_auth = true,
            };
        }
        if (std.mem.eql(u8, node.local_name, "GetStreamUri")) {
            return .{
                .kind = .get_stream_uri,
                .namespace = node.namespace,
                .requires_auth = true,
            };
        }
        if (std.mem.eql(u8, node.local_name, "GetServiceCapabilities")) {
            return .{
                .kind = .get_service_capabilities,
                .namespace = node.namespace,
            };
        }
        return .{ .kind = .unsupported, .namespace = node.namespace };
    }
    return .{ .kind = .unknown, .namespace = node.namespace };
}

fn parseXmlBoolean(text: []const u8) ?bool {
    if (std.mem.eql(u8, text, "true") or
        std.mem.eql(u8, text, "1"))
    {
        return true;
    }
    if (std.mem.eql(u8, text, "false") or
        std.mem.eql(u8, text, "0"))
    {
        return false;
    }
    return null;
}

fn appendScope(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    scope: []const u8,
) std.mem.Allocator.Error!void {
    if (output.items.len != 0) try output.append(allocator, ' ');
    try output.appendSlice(allocator, scope);
}

fn appendScopePart(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    prefix: []const u8,
    value: []const u8,
) std.mem.Allocator.Error!void {
    if (output.items.len != 0) try output.append(allocator, ' ');
    try output.appendSlice(allocator, prefix);
    try appendPercentEncoded(output, allocator, value);
}

fn appendPercentEncoded(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: []const u8,
) std.mem.Allocator.Error!void {
    const hex = "0123456789ABCDEF";
    for (value) |byte| {
        if ((byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-' or byte == '.' or byte == '_' or byte == '~')
        {
            try output.append(allocator, byte);
        } else {
            try output.append(allocator, '%');
            try output.append(allocator, hex[byte >> 4]);
            try output.append(allocator, hex[byte & 0x0f]);
        }
    }
}

fn scopeMatches(candidate: []const u8, probe: []const u8) bool {
    if (probe.len == 0) return true;
    if (!std.mem.startsWith(u8, candidate, probe)) return false;
    if (candidate.len == probe.len) return true;
    if (probe[probe.len - 1] == '/') return true;
    return candidate[probe.len] == '/';
}

fn scopeMatchesAny(scopes_text: []const u8, probe: []const u8) bool {
    var iterator = std.mem.tokenizeAny(u8, scopes_text, " \t\r\n");
    while (iterator.next()) |scope| {
        if (scopeMatches(scope, probe)) return true;
    }
    return false;
}

fn scopesMatch(
    scopes_text: []const u8,
    probe_node: ?*const xml.Node,
) bool {
    const node = probe_node orelse return true;
    var iterator = std.mem.tokenizeAny(u8, node.text, " \t\r\n");
    while (iterator.next()) |probe| {
        if (!scopeMatchesAny(scopes_text, probe)) return false;
    }
    return true;
}

fn typesMatch(probe_node: ?*const xml.Node) bool {
    const node = probe_node orelse return true;
    var iterator = std.mem.tokenizeAny(u8, node.text, " \t\r\n");
    var saw_any = false;
    var matched = false;
    while (iterator.next()) |qualified| {
        saw_any = true;
        var prefix: []const u8 = "";
        var local: []const u8 = qualified;
        if (std.mem.indexOfScalar(u8, qualified, ':')) |index| {
            if (index == 0 or index + 1 >= qualified.len) return false;
            if (std.mem.indexOfScalar(
                u8,
                qualified[index + 1 ..],
                ':',
            ) != null) return false;
            prefix = qualified[0..index];
            local = qualified[index + 1 ..];
        }
        const namespace = node.resolvePrefix(prefix) orelse return false;
        if ((std.mem.eql(u8, namespace, xml.ns_onvif_network) and
            std.mem.eql(u8, local, "NetworkVideoTransmitter")) or
            (std.mem.eql(u8, namespace, xml.ns_onvif_device) and
                std.mem.eql(u8, local, "Device")))
        {
            matched = true;
        }
    }
    return matched or !saw_any;
}

fn isSupportedMatchingRule(text: []const u8) bool {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    return std.mem.eql(u8, trimmed, ws_discovery_rfc3986) or
        std.mem.eql(u8, trimmed, ws_discovery_2009_rfc3986);
}

fn isHostNameOrAddress(text: []const u8) bool {
    for (text) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '.' or byte == '-' or byte == ':';
        if (!allowed) return false;
    }
    return true;
}

fn isUuidUrn(text: []const u8) bool {
    if (text.len != 45 or !std.mem.startsWith(u8, text, "urn:uuid:")) {
        return false;
    }
    const value = text[9..];
    const hyphens = [_]usize{ 8, 13, 18, 23 };
    for (value, 0..) |byte, index| {
        if (std.mem.indexOfScalar(usize, &hyphens, index) != null) {
            if (byte != '-') return false;
        } else if (!isHexDigit(byte)) {
            return false;
        }
    }
    return true;
}

fn isHexDigit(byte: u8) bool {
    return (byte >= '0' and byte <= '9') or
        (byte >= 'a' and byte <= 'f') or
        (byte >= 'A' and byte <= 'F');
}

fn isPrintableText(text: []const u8) bool {
    for (text) |byte| {
        if (byte < 0x20 or byte == 0x7f) return false;
    }
    return true;
}

fn isRequiredText(text: []const u8, maximum: usize) bool {
    return text.len != 0 and text.len <= maximum and isPrintableText(text);
}

fn isUriText(text: []const u8) bool {
    for (text) |byte| {
        if (byte <= 0x20 or byte == 0x7f or
            byte == '<' or byte == '>' or byte == '"')
        {
            return false;
        }
    }
    return true;
}

fn isTokenText(text: []const u8) bool {
    for (text) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '_' or byte == '-' or byte == '.';
        if (!allowed) return false;
    }
    return true;
}

fn isDigestToken(text: []const u8) bool {
    if (text.len == 0 or text.len > 128) return false;
    for (text) |byte| {
        if (byte < 0x21 or byte > 0x7e or
            byte == '"' or byte == '\\' or byte == ',')
        {
            return false;
        }
    }
    return true;
}

fn isValidNonceCount(text: []const u8) bool {
    if (text.len != 8) return false;
    const value = std.fmt.parseInt(u32, text, 16) catch return false;
    return value != 0;
}

fn parseUtcTimestampUs(text: []const u8) ?u64 {
    if (text.len < 20) return null;
    if (text[4] != '-' or text[7] != '-' or
        (text[10] != 'T' and text[10] != 't') or
        text[13] != ':' or text[16] != ':')
    {
        return null;
    }
    const year = parseDecimalDigits(text[0..4]) orelse return null;
    const month = parseDecimalDigits(text[5..7]) orelse return null;
    const day = parseDecimalDigits(text[8..10]) orelse return null;
    const hour = parseDecimalDigits(text[11..13]) orelse return null;
    const minute = parseDecimalDigits(text[14..16]) orelse return null;
    const second = parseDecimalDigits(text[17..19]) orelse return null;
    if (year < 1970 or month == 0 or month > 12 or day == 0 or
        day > daysInMonth(year, month) or hour > 23 or
        minute > 59 or second > 59)
    {
        return null;
    }
    var cursor: usize = 19;
    var fraction_us: u64 = 0;
    if (cursor < text.len and text[cursor] == '.') {
        cursor += 1;
        const start = cursor;
        while (cursor < text.len and std.ascii.isDigit(text[cursor])) {
            cursor += 1;
        }
        const digits = cursor - start;
        if (digits == 0 or digits > 9) return null;
        var index: usize = 0;
        while (index < 6) : (index += 1) {
            fraction_us *= 10;
            if (index < digits) {
                fraction_us += @as(u64, text[start + index] - '0');
            }
        }
    }
    if (cursor >= text.len) return null;
    var offset_seconds: i64 = 0;
    if (text[cursor] == 'Z' or text[cursor] == 'z') {
        cursor += 1;
    } else if (text[cursor] == '+' or text[cursor] == '-') {
        const positive = text[cursor] == '+';
        cursor += 1;
        if (cursor + 5 > text.len or text[cursor + 2] != ':') return null;
        const offset_hour = parseDecimalDigits(
            text[cursor .. cursor + 2],
        ) orelse return null;
        const offset_minute = parseDecimalDigits(
            text[cursor + 3 .. cursor + 5],
        ) orelse return null;
        if (offset_hour > 23 or offset_minute > 59) return null;
        offset_seconds = @as(i64, @intCast(offset_hour)) * 3_600 +
            @as(i64, @intCast(offset_minute)) * 60;
        if (!positive) offset_seconds = -offset_seconds;
        cursor += 5;
    } else {
        return null;
    }
    if (cursor != text.len) return null;
    const days = daysFromCivil(year, month, day);
    const local_seconds = days * 86_400 +
        @as(i64, @intCast(hour)) * 3_600 +
        @as(i64, @intCast(minute)) * 60 +
        @as(i64, @intCast(second));
    const utc_seconds = local_seconds - offset_seconds;
    if (utc_seconds < 0) return null;
    const base_us = std.math.mul(
        u64,
        @intCast(utc_seconds),
        std.time.us_per_s,
    ) catch return null;
    return base_us +| fraction_us;
}

fn parseDecimalDigits(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    var value: u32 = 0;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return null;
        value = std.math.mul(u32, value, 10) catch return null;
        value = std.math.add(
            u32,
            value,
            @as(u32, byte - '0'),
        ) catch return null;
    }
    return value;
}

fn daysFromCivil(year: u32, month: u32, day: u32) i64 {
    var adjusted_year: i64 = @intCast(year);
    const m: i64 = @intCast(month);
    const d: i64 = @intCast(day);
    if (m <= 2) adjusted_year -= 1;
    const era = @divFloor(adjusted_year, 400);
    const year_of_era = adjusted_year - era * 400;
    const shifted_month = if (m > 2) m - 3 else m + 9;
    const day_of_year = @divTrunc(153 * shifted_month + 2, 5) + d - 1;
    const day_of_era = year_of_era * 365 +
        @divTrunc(year_of_era, 4) -
        @divTrunc(year_of_era, 100) +
        day_of_year;
    return era * 146_097 + day_of_era - 719_468;
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

fn isLeapYear(year: u32) bool {
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
}

fn unescapeDigestValue(
    raw: []const u8,
    output: []u8,
) ?[]const u8 {
    var source: usize = 0;
    var length: usize = 0;
    while (source < raw.len) {
        var byte = raw[source];
        source += 1;
        if (byte == '\\') {
            if (source >= raw.len) return null;
            byte = raw[source];
            source += 1;
        }
        if (length >= output.len) return null;
        output[length] = byte;
        length += 1;
    }
    return output[0..length];
}

fn parseDigestAuthorization(input: []const u8) ?DigestFields {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    if (trimmed.len < 7 or
        !std.ascii.eqlIgnoreCase(trimmed[0..7], "Digest "))
    {
        return null;
    }
    var fields = DigestFields{};
    var cursor: usize = 7;
    var count: usize = 0;
    while (cursor < trimmed.len) {
        while (cursor < trimmed.len and
            (trimmed[cursor] == ' ' or trimmed[cursor] == '\t' or
                trimmed[cursor] == ','))
        {
            cursor += 1;
        }
        if (cursor >= trimmed.len) break;
        count += 1;
        if (count > 16) return null;
        const key_start = cursor;
        while (cursor < trimmed.len and trimmed[cursor] != '=') {
            cursor += 1;
        }
        if (cursor >= trimmed.len) return null;
        const key = std.mem.trim(u8, trimmed[key_start..cursor], " \t");
        if (key.len == 0) return null;
        cursor += 1;
        while (cursor < trimmed.len and
            (trimmed[cursor] == ' ' or trimmed[cursor] == '\t'))
        {
            cursor += 1;
        }
        if (cursor >= trimmed.len) return null;
        var value: []const u8 = undefined;
        if (trimmed[cursor] == '"') {
            cursor += 1;
            const value_start = cursor;
            while (cursor < trimmed.len and trimmed[cursor] != '"') {
                if (trimmed[cursor] == '\\') {
                    if (cursor + 1 >= trimmed.len) return null;
                    cursor += 2;
                } else {
                    cursor += 1;
                }
            }
            if (cursor >= trimmed.len) return null;
            value = trimmed[value_start..cursor];
            cursor += 1;
        } else {
            const value_start = cursor;
            while (cursor < trimmed.len and trimmed[cursor] != ',' and
                trimmed[cursor] != ' ' and trimmed[cursor] != '\t')
            {
                cursor += 1;
            }
            value = trimmed[value_start..cursor];
        }
        if (value.len == 0) return null;
        if (std.ascii.eqlIgnoreCase(key, "username")) {
            if (fields.username != null) return null;
            fields.username = value;
        } else if (std.ascii.eqlIgnoreCase(key, "realm")) {
            if (fields.realm != null) return null;
            fields.realm = value;
        } else if (std.ascii.eqlIgnoreCase(key, "nonce")) {
            if (fields.nonce != null) return null;
            fields.nonce = value;
        } else if (std.ascii.eqlIgnoreCase(key, "uri")) {
            if (fields.uri != null) return null;
            fields.uri = value;
        } else if (std.ascii.eqlIgnoreCase(key, "response")) {
            if (fields.response != null) return null;
            fields.response = value;
        } else if (std.ascii.eqlIgnoreCase(key, "qop")) {
            if (fields.qop != null) return null;
            fields.qop = value;
        } else if (std.ascii.eqlIgnoreCase(key, "nc")) {
            if (fields.nc != null) return null;
            fields.nc = value;
        } else if (std.ascii.eqlIgnoreCase(key, "cnonce")) {
            if (fields.cnonce != null) return null;
            fields.cnonce = value;
        } else if (std.ascii.eqlIgnoreCase(key, "algorithm")) {
            if (fields.algorithm != null) return null;
            fields.algorithm = value;
        } else if (std.ascii.eqlIgnoreCase(key, "opaque")) {
            if (fields.opaque_value != null) return null;
            fields.opaque_value = value;
        }
    }
    return fields;
}

fn verifyDigestMd5(
    username: []const u8,
    realm: []const u8,
    password: []const u8,
    method: []const u8,
    uri: []const u8,
    nonce: []const u8,
    nc: []const u8,
    cnonce: []const u8,
    qop: []const u8,
    response_hex: []const u8,
) bool {
    return verifyDigestBytes(
        std.crypto.hash.Md5,
        username,
        realm,
        password,
        method,
        uri,
        nonce,
        nc,
        cnonce,
        qop,
        response_hex,
    );
}

fn verifyDigestSha256(
    username: []const u8,
    realm: []const u8,
    password: []const u8,
    method: []const u8,
    uri: []const u8,
    nonce: []const u8,
    nc: []const u8,
    cnonce: []const u8,
    qop: []const u8,
    response_hex: []const u8,
) bool {
    return verifyDigestBytes(
        std.crypto.hash.sha2.Sha256,
        username,
        realm,
        password,
        method,
        uri,
        nonce,
        nc,
        cnonce,
        qop,
        response_hex,
    );
}

fn verifyDigestBytes(
    comptime H: type,
    username: []const u8,
    realm: []const u8,
    password: []const u8,
    method: []const u8,
    uri: []const u8,
    nonce: []const u8,
    nc: []const u8,
    cnonce: []const u8,
    qop: []const u8,
    response_hex: []const u8,
) bool {
    if (response_hex.len != H.digest_length * 2) return false;
    var first_buffer: [8_192]u8 = undefined;
    var first_writer: std.Io.Writer = .fixed(&first_buffer);
    first_writer.print(
        "{s}:{s}:{s}",
        .{ username, realm, password },
    ) catch return false;
    var ha1: [H.digest_length]u8 = undefined;
    H.hash(first_writer.buffered(), &ha1, .{});
    const ha1_hex = std.fmt.bytesToHex(ha1, .lower);

    var second_buffer: [16_384]u8 = undefined;
    var second_writer: std.Io.Writer = .fixed(&second_buffer);
    second_writer.print(
        "{s}:{s}",
        .{ method, uri },
    ) catch return false;
    var ha2: [H.digest_length]u8 = undefined;
    H.hash(second_writer.buffered(), &ha2, .{});
    const ha2_hex = std.fmt.bytesToHex(ha2, .lower);

    var response_buffer: [2_048]u8 = undefined;
    var response_writer: std.Io.Writer = .fixed(&response_buffer);
    response_writer.print(
        "{s}:{s}:{s}:{s}:{s}:{s}",
        .{ ha1_hex[0..], nonce, nc, cnonce, qop, ha2_hex[0..] },
    ) catch return false;
    var expected: [H.digest_length]u8 = undefined;
    H.hash(response_writer.buffered(), &expected, .{});
    var provided: [H.digest_length]u8 = undefined;
    _ = std.fmt.hexToBytes(&provided, response_hex) catch return false;
    return std.crypto.timing_safe.eql(
        [H.digest_length]u8,
        expected,
        provided,
    );
}

fn digestReplayKey(
    nonce: []const u8,
    username: []const u8,
    cnonce: []const u8,
    nc: []const u8,
) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("digest:");
    hasher.update(nonce);
    hasher.update(":");
    hasher.update(username);
    hasher.update(":");
    hasher.update(cnonce);
    hasher.update(":");
    hasher.update(nc);
    var key: [32]u8 = undefined;
    hasher.final(&key);
    return key;
}

fn wsSecurityReplayKey(
    nonce: []const u8,
    created: []const u8,
    username: []const u8,
) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("wsse:");
    hasher.update(nonce);
    hasher.update(":");
    hasher.update(created);
    hasher.update(":");
    hasher.update(username);
    var key: [32]u8 = undefined;
    hasher.final(&key);
    return key;
}

fn decodeBase64Flexible(
    output: []u8,
    input: []const u8,
) error{InvalidBase64}!usize {
    if (input.len == 0 or input.len > 512 or output.len == 0) {
        return error.InvalidBase64;
    }
    const standard_decoder = std.base64.standard.Decoder;
    if (standard_decoder.calcSizeForSlice(input)) |size| {
        if (size > output.len) return error.InvalidBase64;
        standard_decoder.decode(output[0..size], input) catch
            return error.InvalidBase64;
        return size;
    } else |_| {}
    const no_pad_decoder = std.base64.standard_no_pad.Decoder;
    const size = no_pad_decoder.calcSizeForSlice(input) catch
        return error.InvalidBase64;
    if (size > output.len) return error.InvalidBase64;
    no_pad_decoder.decode(output[0..size], input) catch
        return error.InvalidBase64;
    return size;
}

fn testConfig() Config {
    return .{
        .advertised_host = "127.0.0.1",
        .http_port = 8080,
        .device_uuid = "urn:uuid:11111111-2222-4333-8444-555555555555",
        .device_name = "Entrance <1>",
        .manufacturer = "Rivulet",
        .model = "Rivulet Media Server",
        .firmware_version = "0.1.0",
        .serial_number = "rivulet-0001",
        .hardware_id = "rivulet-hw",
        .location = "Lab A",
        .stream_uri = "rtsp://127.0.0.1:8554/live",
        .profile_token = "profile_main",
        .profile_name = "Main & Test",
        .width = 640,
        .height = 480,
        .frame_rate = 15,
        .bitrate_kbps = 1_000,
        .gop_length = 30,
        .username = "admin",
        .password = "secret",
        .realm = "rivulet",
    };
}

fn testSeed() [std.Random.DefaultCsprng.secret_seed_length]u8 {
    return @splat(0x5a);
}

fn soapRequest(
    allocator: std.mem.Allocator,
    body: []const u8,
) std.mem.Allocator.Error![]u8 {
    return allocator.print(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
            "<s:Envelope xmlns:s=\"" ++ xml.ns_soap12 ++ "\">" ++
            "<s:Body>{s}</s:Body></s:Envelope>",
        .{body},
    );
}

fn findHeader(response: *const Response, name: []const u8) ?[]const u8 {
    for (response.headers.items) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) {
            return header.value;
        }
    }
    return null;
}

fn findChallenge(
    response: *const Response,
    algorithm: []const u8,
) ?[]const u8 {
    for (response.headers.items) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "WWW-Authenticate")) {
            continue;
        }
        if (std.mem.indexOf(u8, header.value, algorithm) == null) continue;
        return header.value;
    }
    return null;
}

fn buildDigestAuthorization(
    allocator: std.mem.Allocator,
    challenge: []const u8,
    target: []const u8,
    algorithm: []const u8,
) ![]u8 {
    const fields = parseDigestAuthorization(challenge) orelse
        return error.InvalidChallenge;
    const nonce = fields.nonce.?;
    const opaque_value = fields.opaque_value.?;
    const nc = "00000001";
    const cnonce = "testcnonce";
    var response_hex: [64]u8 = undefined;
    var response_len: usize = 0;
    if (std.mem.eql(u8, algorithm, "MD5")) {
        const digest = try testDigestHex(
            std.crypto.hash.Md5,
            nonce,
            nc,
            cnonce,
            target,
        );
        @memcpy(response_hex[0..digest.len], &digest);
        response_len = digest.len;
    } else {
        const digest = try testDigestHex(
            std.crypto.hash.sha2.Sha256,
            nonce,
            nc,
            cnonce,
            target,
        );
        @memcpy(response_hex[0..digest.len], &digest);
        response_len = digest.len;
    }
    return allocator.print(
        "Digest username=\"{s}\", realm=\"{s}\", nonce=\"{s}\", " ++
            "uri=\"{s}\", algorithm={s}, response=\"{s}\", " ++
            "qop=auth, nc={s}, cnonce=\"{s}\", opaque=\"{s}\"",
        .{
            "admin",
            "rivulet",
            nonce,
            target,
            algorithm,
            response_hex[0..response_len],
            nc,
            cnonce,
            opaque_value,
        },
    );
}

fn testDigestHex(
    comptime H: type,
    nonce: []const u8,
    nc: []const u8,
    cnonce: []const u8,
    target: []const u8,
) ![H.digest_length * 2]u8 {
    var first_buffer: [2_048]u8 = undefined;
    var first_writer: std.Io.Writer = .fixed(&first_buffer);
    try first_writer.writeAll("admin:rivulet:secret");
    var ha1: [H.digest_length]u8 = undefined;
    H.hash(first_writer.buffered(), &ha1, .{});
    const ha1_hex = std.fmt.bytesToHex(ha1, .lower);

    var second_buffer: [2_048]u8 = undefined;
    var second_writer: std.Io.Writer = .fixed(&second_buffer);
    try second_writer.print("POST:{s}", .{target});
    var ha2: [H.digest_length]u8 = undefined;
    H.hash(second_writer.buffered(), &ha2, .{});
    const ha2_hex = std.fmt.bytesToHex(ha2, .lower);

    var third_buffer: [2_048]u8 = undefined;
    var third_writer: std.Io.Writer = .fixed(&third_buffer);
    try third_writer.print(
        "{s}:{s}:{s}:{s}:auth:{s}",
        .{ ha1_hex[0..], nonce, nc, cnonce, ha2_hex[0..] },
    );
    var digest: [H.digest_length]u8 = undefined;
    H.hash(third_writer.buffered(), &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn authenticatedRequest(
    service: *OnvifService,
    allocator: std.mem.Allocator,
    target: []const u8,
    body: []const u8,
    now_us: u64,
    algorithm: []const u8,
) !Response {
    var unauthorized = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = target,
            .content_type = soap_content_type,
            .body = body,
        },
        now_us,
        0,
    );
    defer unauthorized.deinit(allocator);
    if (unauthorized.status != 401) return error.WriteFailed;
    const challenge = findChallenge(&unauthorized, algorithm) orelse
        return error.TestExpectedChallenge;
    const authorization = try buildDigestAuthorization(
        allocator,
        challenge,
        target,
        algorithm,
    );
    defer allocator.free(authorization);
    return service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = target,
            .content_type = soap_content_type,
            .authorization = authorization,
            .body = body,
        },
        now_us,
        0,
    );
}

fn encodeBase64(
    allocator: std.mem.Allocator,
    input: []const u8,
) std.mem.Allocator.Error![]u8 {
    const size = std.base64.standard.Encoder.calcSize(input.len);
    const output = try allocator.alloc(u8, size);
    _ = std.base64.standard.Encoder.encode(output, input);
    return output;
}

fn wsSecurityRequest(
    allocator: std.mem.Allocator,
    body: []const u8,
    nonce_raw: []const u8,
    created: []const u8,
    password: []const u8,
) std.mem.Allocator.Error![]u8 {
    const nonce_b64 = try encodeBase64(allocator, nonce_raw);
    defer allocator.free(nonce_b64);
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(nonce_raw);
    hasher.update(created);
    hasher.update(password);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    const digest_b64 = try encodeBase64(allocator, &digest);
    defer allocator.free(digest_b64);
    return allocator.print(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
            "<s:Envelope xmlns:s=\"" ++ xml.ns_soap12 ++ "\" " ++
            "xmlns:wsse=\"" ++ xml.ns_wsse ++ "\" " ++
            "xmlns:wsu=\"" ++ xml.ns_wsu ++ "\" " ++
            "xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\" " ++
            "xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\" " ++
            "xmlns:tt=\"" ++ xml.ns_onvif_schema ++ "\">" ++
            "<s:Header><wsse:Security><wsse:UsernameToken>" ++
            "<wsse:Username>admin</wsse:Username>" ++
            "<wsse:Password Type=\"" ++ wsse_password_digest ++ "\">" ++
            "{s}</wsse:Password><wsse:Nonce " ++
            "EncodingType=\"http://docs.oasis-open.org/wss/2004/01/" ++
            "oasis-200401-wss-soap-message-security-1.0#Base64Binary\">" ++
            "{s}</wsse:Nonce><wsu:Created>{s}</wsu:Created>" ++
            "</wsse:UsernameToken></wsse:Security></s:Header>" ++
            "<s:Body>{s}</s:Body></s:Envelope>",
        .{ digest_b64, nonce_b64, created, body },
    );
}

fn probeRequest(
    allocator: std.mem.Allocator,
    types: []const u8,
    scopes: []const u8,
) std.mem.Allocator.Error![]u8 {
    return allocator.print(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
            "<s:Envelope xmlns:s=\"" ++ xml.ns_soap12 ++ "\" " ++
            "xmlns:a=\"" ++ xml.ns_ws_addr ++ "\" " ++
            "xmlns:d=\"" ++ xml.ns_ws_discovery ++ "\" " ++
            "xmlns:dn=\"" ++ xml.ns_onvif_network ++ "\" " ++
            "xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\" " ++
            "xmlns:wrong=\"urn:wrong\">" ++
            "<s:Header><a:Action>{s}</a:Action>" ++
            "<a:MessageID>urn:uuid:probe-1</a:MessageID></s:Header>" ++
            "<s:Body><d:Probe><d:Types>{s}</d:Types>" ++
            "<d:Scopes>{s}</d:Scopes></d:Probe></s:Body></s:Envelope>",
        .{ ws_discovery_action_probe, types, scopes },
    );
}

test "ONVIF configuration validates URIs, UUID and secret settings" {
    var config = testConfig();
    try config.validate();
    config.http_port = 0;
    try std.testing.expectError(
        error.InvalidConfiguration,
        config.validate(),
    );
    var invalid_uuid = testConfig();
    invalid_uuid.device_uuid = "urn:uuid:not-a-uuid";
    try std.testing.expectError(
        error.InvalidConfiguration,
        invalid_uuid.validate(),
    );
    var invalid_stream = testConfig();
    invalid_stream.stream_uri = "http://127.0.0.1/live";
    try std.testing.expectError(
        error.InvalidConfiguration,
        invalid_stream.validate(),
    );
    var invalid_realm = testConfig();
    invalid_realm.realm = "bad\"realm";
    try std.testing.expectError(
        error.InvalidConfiguration,
        invalid_realm.validate(),
    );
}

test "ONVIF GetCapabilities and GetServices expose bounded endpoints" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();

    const capabilities_body = try soapRequest(
        allocator,
        "<tds:GetCapabilities xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\"/>",
    );
    defer allocator.free(capabilities_body);
    var capabilities_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = capabilities_body,
        },
        100,
        0,
    );
    defer capabilities_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), capabilities_response.status);

    var capabilities_doc = try xml.Document.parse(
        allocator,
        capabilities_response.body,
    );
    defer capabilities_doc.deinit();
    const capabilities = capabilities_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetCapabilitiesResponse").?
        .child(xml.ns_onvif_device, "Capabilities").?;
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8080/onvif/device_service",
        capabilities.child(xml.ns_onvif_schema, "Device").?
            .child(xml.ns_onvif_schema, "XAddr").?.text,
    );
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8080/onvif/media_service",
        capabilities.child(xml.ns_onvif_schema, "Media").?
            .child(xml.ns_onvif_schema, "XAddr").?.text,
    );

    const services_body = try soapRequest(
        allocator,
        "<tds:GetServices xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:IncludeCapability>false</tds:IncludeCapability>" ++
            "</tds:GetServices>",
    );
    defer allocator.free(services_body);
    var services_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = services_body,
        },
        200,
        0,
    );
    defer services_response.deinit(allocator);
    var services_doc = try xml.Document.parse(
        allocator,
        services_response.body,
    );
    defer services_doc.deinit();
    const response_node = services_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetServicesResponse").?;
    try std.testing.expectEqual(@as(usize, 2), response_node.children.len);
    try std.testing.expectEqualStrings(
        xml.ns_onvif_device,
        response_node.children[0]
            .child(xml.ns_onvif_device, "Namespace").?.text,
    );
    try std.testing.expectEqualStrings(
        xml.ns_onvif_media,
        response_node.children[1]
            .child(xml.ns_onvif_device, "Namespace").?.text,
    );
    const device_version = response_node.children[0]
        .child(xml.ns_onvif_device, "Version").?;
    try std.testing.expectEqualStrings(
        "26",
        device_version.child(xml.ns_onvif_schema, "Major").?.text,
    );
    try std.testing.expectEqualStrings(
        "06",
        device_version.child(xml.ns_onvif_schema, "Minor").?.text,
    );
    const media_version = response_node.children[1]
        .child(xml.ns_onvif_device, "Version").?;
    try std.testing.expectEqualStrings(
        "24",
        media_version.child(xml.ns_onvif_schema, "Major").?.text,
    );
    try std.testing.expectEqualStrings(
        "12",
        media_version.child(xml.ns_onvif_schema, "Minor").?.text,
    );
    try std.testing.expect(
        response_node.children[0]
            .child(xml.ns_onvif_device, "Capabilities") == null,
    );
    try std.testing.expect(
        response_node.children[1]
            .child(xml.ns_onvif_device, "Capabilities") == null,
    );
    try std.testing.expectEqual(@as(u64, 1), service.stats().get_capabilities);
    try std.testing.expectEqual(@as(u64, 1), service.stats().get_services);
}

test "ONVIF GetServices includes requested service capabilities" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const body = try soapRequest(
        allocator,
        "<tds:GetServices xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:IncludeCapability>1</tds:IncludeCapability>" ++
            "</tds:GetServices>",
    );
    defer allocator.free(body);
    var response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        100,
        0,
    );
    defer response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    var document = try xml.Document.parse(allocator, response.body);
    defer document.deinit();
    const services = document.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetServicesResponse").?;
    const device_service = services.children[0];
    const device_caps = device_service
        .child(xml.ns_onvif_device, "Capabilities").?
        .child(xml.ns_onvif_device, "Capabilities").?;
    const security = device_caps
        .child(xml.ns_onvif_device, "Security").?;
    try std.testing.expectEqualStrings(
        "true",
        security.attribute("HttpDigest").?,
    );
    try std.testing.expectEqualStrings(
        "true",
        security.attribute("UsernameToken").?,
    );
    try std.testing.expectEqualStrings(
        "MD5 SHA-256",
        security.attribute("HashingAlgorithms").?,
    );
    const system = device_caps.child(xml.ns_onvif_device, "System").?;
    try std.testing.expectEqualStrings(
        "true",
        system.attribute("DiscoveryBye").?,
    );

    const media_service = services.children[1];
    const media_caps = media_service
        .child(xml.ns_onvif_device, "Capabilities").?
        .child(xml.ns_onvif_media, "Capabilities").?;
    try std.testing.expectEqualStrings(
        "1",
        media_caps
            .child(xml.ns_onvif_media, "ProfileCapabilities").?
            .attribute("MaximumNumberOfProfiles").?,
    );
    try std.testing.expectEqualStrings(
        "true",
        media_caps
            .child(xml.ns_onvif_media, "StreamingCapabilities").?
            .attribute("RTP_RTSP_TCP").?,
    );

    const invalid_body = try soapRequest(
        allocator,
        "<tds:GetServices xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:IncludeCapability>yes</tds:IncludeCapability>" ++
            "</tds:GetServices>",
    );
    defer allocator.free(invalid_body);
    var invalid_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = invalid_body,
        },
        101,
        0,
    );
    defer invalid_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 500), invalid_response.status);
    try std.testing.expect(
        std.mem.indexOf(u8, invalid_response.body, "ter:InvalidArgs") != null,
    );
}

test "ONVIF GetCapabilities filters requested categories" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const device_body = try soapRequest(
        allocator,
        "<tds:GetCapabilities xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:Category>Device</tds:Category>" ++
            "</tds:GetCapabilities>",
    );
    defer allocator.free(device_body);
    var device_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = device_body,
        },
        200,
        0,
    );
    defer device_response.deinit(allocator);
    var device_doc = try xml.Document.parse(
        allocator,
        device_response.body,
    );
    defer device_doc.deinit();
    const device_caps = device_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetCapabilitiesResponse").?
        .child(xml.ns_onvif_device, "Capabilities").?;
    try std.testing.expect(
        device_caps.child(xml.ns_onvif_schema, "Device") != null,
    );
    try std.testing.expect(
        device_caps.child(xml.ns_onvif_schema, "Media") == null,
    );

    const media_body = try soapRequest(
        allocator,
        "<tds:GetCapabilities xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:Category>Media</tds:Category>" ++
            "</tds:GetCapabilities>",
    );
    defer allocator.free(media_body);
    var media_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = media_body,
        },
        201,
        0,
    );
    defer media_response.deinit(allocator);
    var media_doc = try xml.Document.parse(allocator, media_response.body);
    defer media_doc.deinit();
    const media_caps = media_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetCapabilitiesResponse").?
        .child(xml.ns_onvif_device, "Capabilities").?;
    try std.testing.expect(
        media_caps.child(xml.ns_onvif_schema, "Device") == null,
    );
    try std.testing.expect(
        media_caps.child(xml.ns_onvif_schema, "Media") != null,
    );

    const unsupported_body = try soapRequest(
        allocator,
        "<tds:GetCapabilities xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\">" ++
            "<tds:Category>Events</tds:Category>" ++
            "</tds:GetCapabilities>",
    );
    defer allocator.free(unsupported_body);
    var unsupported_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = unsupported_body,
        },
        202,
        0,
    );
    defer unsupported_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 500), unsupported_response.status);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            unsupported_response.body,
            "ter:NoSuchService",
        ) != null,
    );
}

test "ONVIF service capabilities advertise bounded auth and streaming" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const device_body = try soapRequest(
        allocator,
        "<tds:GetServiceCapabilities xmlns:tds=\"" ++
            xml.ns_onvif_device ++ "\"/>",
    );
    defer allocator.free(device_body);
    var device_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = device_body,
        },
        300,
        0,
    );
    defer device_response.deinit(allocator);
    var device_doc = try xml.Document.parse(
        allocator,
        device_response.body,
    );
    defer device_doc.deinit();
    const device_caps = device_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_device, "GetServiceCapabilitiesResponse").?
        .child(xml.ns_onvif_device, "Capabilities").?;
    const security = device_caps.child(xml.ns_onvif_device, "Security").?;
    try std.testing.expectEqualStrings(
        "true",
        security.attribute("HttpDigest").?,
    );
    try std.testing.expectEqualStrings(
        "true",
        security.attribute("UsernameToken").?,
    );
    try std.testing.expectEqualStrings(
        "MD5 SHA-256",
        security.attribute("HashingAlgorithms").?,
    );

    const media_body = try soapRequest(
        allocator,
        "<trt:GetServiceCapabilities xmlns:trt=\"" ++
            xml.ns_onvif_media ++ "\"/>",
    );
    defer allocator.free(media_body);
    var media_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = media_body,
        },
        301,
        0,
    );
    defer media_response.deinit(allocator);
    var media_doc = try xml.Document.parse(allocator, media_response.body);
    defer media_doc.deinit();
    const media_caps = media_doc.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_media, "GetServiceCapabilitiesResponse").?
        .child(xml.ns_onvif_media, "Capabilities").?;
    try std.testing.expectEqualStrings(
        "false",
        media_caps.child(xml.ns_onvif_media, "StreamingCapabilities").?
            .attribute("RTPMulticast").?,
    );
    try std.testing.expectEqualStrings(
        "true",
        media_caps.child(xml.ns_onvif_media, "StreamingCapabilities").?
            .attribute("RTP_RTSP_TCP").?,
    );
    try std.testing.expectEqual(
        @as(u64, 2),
        service.stats().get_service_capabilities,
    );
}

test "ONVIF GetProfiles requires Digest and returns a Profile S profile" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const body = try soapRequest(
        allocator,
        "<trt:GetProfiles xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\"/>",
    );
    defer allocator.free(body);

    var unauthorized = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        1_000,
        0,
    );
    defer unauthorized.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), unauthorized.status);
    try std.testing.expectEqual(@as(usize, 2), unauthorized.headers.items.len);
    try std.testing.expect(
        findChallenge(&unauthorized, "MD5") != null,
    );
    try std.testing.expect(
        findChallenge(&unauthorized, "SHA-256") != null,
    );

    var response = try authenticatedRequest(
        &service,
        allocator,
        media_service_path,
        body,
        2_000,
        "MD5",
    );
    defer response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    var document = try xml.Document.parse(allocator, response.body);
    defer document.deinit();
    const profile = document.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_media, "GetProfilesResponse").?
        .child(xml.ns_onvif_media, "Profiles").?;
    try std.testing.expectEqualStrings(
        "profile_main",
        profile.attribute("token").?,
    );
    try std.testing.expectEqualStrings(
        "true",
        profile.attribute("fixed").?,
    );
    try std.testing.expectEqualStrings(
        "Main & Test",
        profile.child(xml.ns_onvif_schema, "Name").?.text,
    );
    const encoder = profile
        .child(xml.ns_onvif_schema, "VideoEncoderConfiguration").?;
    try std.testing.expectEqualStrings(
        "H264",
        encoder.child(xml.ns_onvif_schema, "Encoding").?.text,
    );
    try std.testing.expectEqualStrings(
        "640",
        encoder.child(xml.ns_onvif_schema, "Resolution").?
            .child(xml.ns_onvif_schema, "Width").?.text,
    );
    try std.testing.expectEqual(@as(u64, 1), service.stats().get_profiles);
    try std.testing.expectEqual(@as(u64, 1), service.stats().http_digest_successes);
}

test "ONVIF SHA-256 Digest and replay rejection are enforced" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const body = try soapRequest(
        allocator,
        "<trt:GetProfiles xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\"/>",
    );
    defer allocator.free(body);

    var unauthorized = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        10_000,
        0,
    );
    defer unauthorized.deinit(allocator);
    const challenge = findChallenge(&unauthorized, "SHA-256") orelse
        return error.TestExpectedSha256Challenge;
    const auth = try buildDigestAuthorization(
        allocator,
        challenge,
        media_service_path,
        "SHA-256",
    );
    defer allocator.free(auth);
    var accepted = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .authorization = auth,
            .body = body,
        },
        20_000,
        0,
    );
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), accepted.status);

    var replayed = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .authorization = auth,
            .body = body,
        },
        21_000,
        0,
    );
    defer replayed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), replayed.status);
    try std.testing.expectEqual(@as(u64, 1), service.stats().replay_rejections);
}

test "ONVIF Digest rejects tampering and expired nonces" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const body = try soapRequest(
        allocator,
        "<trt:GetProfiles xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\"/>",
    );
    defer allocator.free(body);

    var unauthorized = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        100_000,
        0,
    );
    defer unauthorized.deinit(allocator);
    const challenge = findChallenge(&unauthorized, "MD5") orelse
        return error.TestExpectedMd5Challenge;
    const auth = try buildDigestAuthorization(
        allocator,
        challenge,
        media_service_path,
        "MD5",
    );
    defer allocator.free(auth);
    const tampered = try allocator.dupe(u8, auth);
    defer allocator.free(tampered);
    const marker = "response=\"";
    const marker_index = std.mem.indexOf(u8, tampered, marker) orelse
        return error.TestExpectedDigestResponse;
    const hex_start = marker_index + marker.len;
    tampered[hex_start] = if (tampered[hex_start] == '0') '1' else '0';

    var tampered_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .authorization = tampered,
            .body = body,
        },
        100_001,
        0,
    );
    defer tampered_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), tampered_response.status);

    const expired_at = 100_000 +
        300 * std.time.us_per_s;
    var expired_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .authorization = auth,
            .body = body,
        },
        expired_at,
        0,
    );
    defer expired_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), expired_response.status);
    try std.testing.expectEqual(
        @as(u64, 2),
        service.stats().authentication_failures,
    );
}

test "ONVIF Created timestamp parser enforces UTC calendar rules" {
    const reference = parseUtcTimestampUs(
        "2026-12-08T00:00:00Z",
    ) orelse return error.TestExpectedTimestamp;
    try std.testing.expectEqual(
        @as(u64, 0),
        parseUtcTimestampUs("1970-01-01T00:00:00Z").?,
    );
    try std.testing.expectEqual(
        @as(u64, 1_500_000),
        parseUtcTimestampUs("1970-01-01T00:00:01.5Z").?,
    );
    try std.testing.expectEqual(
        reference,
        parseUtcTimestampUs("2026-12-08T08:00:00+08:00").?,
    );
    try std.testing.expectEqual(
        reference,
        parseUtcTimestampUs("2026-12-07T19:00:00-05:00").?,
    );
    try std.testing.expect(
        parseUtcTimestampUs("2024-02-29T00:00:00Z") != null,
    );
    try std.testing.expect(
        parseUtcTimestampUs("2023-02-29T00:00:00Z") == null,
    );
    try std.testing.expect(
        parseUtcTimestampUs("2026-12-08T00:00:00") == null,
    );
    try std.testing.expect(
        parseUtcTimestampUs("2026-12-08T00:00:00.123456789Z") != null,
    );
    try std.testing.expect(
        parseUtcTimestampUs("2026-12-08T00:00:00.1234567890Z") == null,
    );
    try std.testing.expect(
        parseUtcTimestampUs("1969-12-31T23:59:59Z") == null,
    );
    var unescaped: [16]u8 = undefined;
    try std.testing.expectEqualStrings(
        "a b\"c\\",
        unescapeDigestValue("a\\ b\\\"c\\\\", &unescaped).?,
    );
    try std.testing.expect(
        unescapeDigestValue("trailing\\", &unescaped) == null,
    );
}

test "ONVIF WS-Security UsernameToken authenticates once" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const operation =
        "<trt:GetProfiles xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\"/>";
    const nonce_raw = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    const created = "2026-12-08T00:00:00Z";
    const body = try wsSecurityRequest(
        allocator,
        operation,
        &nonce_raw,
        created,
        "secret",
    );
    defer allocator.free(body);
    const created_us = parseUtcTimestampUs(created) orelse
        return error.TestExpectedTimestamp;

    var accepted = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        30_000,
        created_us,
    );
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), accepted.status);
    var replayed = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = body,
        },
        31_000,
        created_us + 1_000,
    );
    defer replayed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), replayed.status);
    try std.testing.expectEqualStrings(
        soap_content_type,
        replayed.content_type,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, replayed.body, "ter:NotAuthorized") != null,
    );
    try std.testing.expectEqual(@as(u64, 1), service.stats().ws_security_successes);
    try std.testing.expectEqual(@as(u64, 1), service.stats().replay_rejections);

    const stale_created = "2026-12-07T23:50:00Z";
    const stale_body = try wsSecurityRequest(
        allocator,
        operation,
        &[_]u8{ 0x71, 0x72, 0x73 },
        stale_created,
        "secret",
    );
    defer allocator.free(stale_body);
    var stale_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = stale_body,
        },
        32_000,
        created_us,
    );
    defer stale_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), stale_response.status);
    try std.testing.expect(
        std.mem.indexOf(u8, stale_response.body, "ter:NotAuthorized") != null,
    );

    const future_body = try wsSecurityRequest(
        allocator,
        operation,
        &[_]u8{ 0x81, 0x82, 0x83 },
        "2026-12-08T00:10:00Z",
        "secret",
    );
    defer allocator.free(future_body);
    var future_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = future_body,
        },
        33_000,
        created_us,
    );
    defer future_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), future_response.status);

    const invalid_date_body = try wsSecurityRequest(
        allocator,
        operation,
        &[_]u8{ 0x91, 0x92, 0x93 },
        "not-a-date",
        "secret",
    );
    defer allocator.free(invalid_date_body);
    var invalid_date_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = invalid_date_body,
        },
        34_000,
        created_us,
    );
    defer invalid_date_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), invalid_date_response.status);

    const offset_created = "2026-12-08T08:00:00.123456+08:00";
    const offset_created_us = parseUtcTimestampUs(offset_created) orelse
        return error.TestExpectedTimestamp;
    const offset_body = try wsSecurityRequest(
        allocator,
        operation,
        &[_]u8{ 0xa1, 0xa2, 0xa3 },
        offset_created,
        "secret",
    );
    defer allocator.free(offset_body);
    var offset_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = media_service_path,
            .content_type = soap_content_type,
            .body = offset_body,
        },
        35_000,
        offset_created_us,
    );
    defer offset_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), offset_response.status);
}

test "ONVIF GetStreamUri validates StreamSetup and profile tokens" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const valid_body = try soapRequest(
        allocator,
        "<trt:GetStreamUri xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\" " ++
            "xmlns:tt=\"" ++ xml.ns_onvif_schema ++ "\">" ++
            "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>" ++
            "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport>" ++
            "</trt:StreamSetup><trt:ProfileToken>profile_main" ++
            "</trt:ProfileToken></trt:GetStreamUri>",
    );
    defer allocator.free(valid_body);
    var response = try authenticatedRequest(
        &service,
        allocator,
        media_service_path,
        valid_body,
        40_000,
        "MD5",
    );
    defer response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    var document = try xml.Document.parse(allocator, response.body);
    defer document.deinit();
    const media_uri = document.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_onvif_media, "GetStreamUriResponse").?
        .child(xml.ns_onvif_media, "MediaUri").?;
    try std.testing.expectEqualStrings(
        "rtsp://127.0.0.1:8554/live",
        media_uri.child(xml.ns_onvif_schema, "Uri").?.text,
    );
    try std.testing.expectEqualStrings(
        "false",
        media_uri.child(xml.ns_onvif_schema, "InvalidAfterConnect").?.text,
    );
    try std.testing.expectEqualStrings(
        "false",
        media_uri.child(xml.ns_onvif_schema, "InvalidAfterReboot").?.text,
    );
    try std.testing.expectEqualStrings(
        "PT0S",
        media_uri.child(xml.ns_onvif_schema, "Timeout").?.text,
    );

    const unknown_profile = try soapRequest(
        allocator,
        "<trt:GetStreamUri xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\" " ++
            "xmlns:tt=\"" ++ xml.ns_onvif_schema ++ "\">" ++
            "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>" ++
            "<tt:Transport><tt:Protocol>UDP</tt:Protocol></tt:Transport>" ++
            "</trt:StreamSetup><trt:ProfileToken>missing</trt:ProfileToken>" ++
            "</trt:GetStreamUri>",
    );
    defer allocator.free(unknown_profile);
    var unknown_response = try authenticatedRequest(
        &service,
        allocator,
        media_service_path,
        unknown_profile,
        41_000,
        "MD5",
    );
    defer unknown_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 500), unknown_response.status);
    try std.testing.expect(
        std.mem.indexOf(u8, unknown_response.body, "ter:NoProfile") != null,
    );

    const invalid_setup = try soapRequest(
        allocator,
        "<trt:GetStreamUri xmlns:trt=\"" ++ xml.ns_onvif_media ++ "\" " ++
            "xmlns:tt=\"" ++ xml.ns_onvif_schema ++ "\">" ++
            "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>" ++
            "<tt:Transport><tt:Protocol>HTTP</tt:Protocol></tt:Transport>" ++
            "</trt:StreamSetup><trt:ProfileToken>profile_main" ++
            "</trt:ProfileToken></trt:GetStreamUri>",
    );
    defer allocator.free(invalid_setup);
    var invalid_response = try authenticatedRequest(
        &service,
        allocator,
        media_service_path,
        invalid_setup,
        42_000,
        "MD5",
    );
    defer invalid_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 500), invalid_response.status);
    try std.testing.expect(
        std.mem.indexOf(u8, invalid_response.body, "ter:InvalidStreamSetup") !=
            null,
    );
}

test "ONVIF discovery emits ProbeMatches and filters probes" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    const probe = try probeRequest(
        allocator,
        "dn:NetworkVideoTransmitter",
        "onvif://www.onvif.org/hardware",
    );
    defer allocator.free(probe);
    const matches = (try service.handleDiscovery(allocator, probe)).?;
    defer allocator.free(matches);
    var document = try xml.Document.parse(allocator, matches);
    defer document.deinit();
    const header = document.root.child(xml.ns_soap12, "Header").?;
    try std.testing.expectEqualStrings(
        ws_discovery_action_probe_matches,
        header.child(xml.ns_ws_addr, "Action").?.text,
    );
    try std.testing.expectEqualStrings(
        "urn:uuid:probe-1",
        header.child(xml.ns_ws_addr, "RelatesTo").?.text,
    );
    try std.testing.expectEqualStrings(
        ws_addressing_anonymous,
        header.child(xml.ns_ws_addr, "To").?.text,
    );
    const app_sequence = header.child(xml.ns_ws_discovery, "AppSequence").?;
    try std.testing.expectEqualStrings(
        "1",
        app_sequence.attribute("InstanceId").?,
    );
    try std.testing.expectEqualStrings(
        "1",
        app_sequence.attribute("MessageNumber").?,
    );
    const match = document.root
        .child(xml.ns_soap12, "Body").?
        .child(xml.ns_ws_discovery, "ProbeMatches").?
        .child(xml.ns_ws_discovery, "ProbeMatch").?;
    try std.testing.expectEqualStrings(
        "urn:uuid:11111111-2222-4333-8444-555555555555",
        match.child(xml.ns_ws_addr, "EndpointReference").?
            .child(xml.ns_ws_addr, "Address").?.text,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            match.child(xml.ns_ws_discovery, "XAddrs").?.text,
            "/onvif/device_service",
        ) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            match.child(xml.ns_ws_discovery, "Scopes").?.text,
            "hardware/rivulet-hw",
        ) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            match.child(xml.ns_ws_discovery, "Scopes").?.text,
            "Entrance%20%3C1%3E",
        ) != null,
    );
    try std.testing.expectEqual(@as(u64, 1), service.stats().discovery_matches);

    const device_type_probe = try probeRequest(allocator, "tds:Device", "");
    defer allocator.free(device_type_probe);
    const device_type_matches =
        (try service.handleDiscovery(allocator, device_type_probe)).?;
    defer allocator.free(device_type_matches);
    try std.testing.expectEqual(
        @as(u64, 2),
        service.stats().discovery_matches,
    );

    const unrelated = try probeRequest(
        allocator,
        "dn:NetworkVideoDisplay",
        "",
    );
    defer allocator.free(unrelated);
    try std.testing.expect(
        try service.handleDiscovery(allocator, unrelated) == null,
    );
    const wrong_scope = try probeRequest(
        allocator,
        "",
        "onvif://www.onvif.org/hardware/other",
    );
    defer allocator.free(wrong_scope);
    try std.testing.expect(
        try service.handleDiscovery(allocator, wrong_scope) == null,
    );
    const wrong_namespace = try probeRequest(
        allocator,
        "wrong:NetworkVideoTransmitter",
        "",
    );
    defer allocator.free(wrong_namespace);
    try std.testing.expect(
        try service.handleDiscovery(allocator, wrong_namespace) == null,
    );
    const missing_action =
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"" ++
        xml.ns_soap12 ++ "\" xmlns:d=\"" ++ xml.ns_ws_discovery ++
        "\"><s:Header/><s:Body><d:Probe/></s:Body></s:Envelope>";
    try std.testing.expect(
        try service.handleDiscovery(allocator, missing_action) == null,
    );
    try std.testing.expect(
        try service.handleDiscovery(allocator, "<broken") == null,
    );
    const hello = try service.buildHello(allocator);
    defer allocator.free(hello);
    const bye = try service.buildBye(allocator);
    defer allocator.free(bye);
    try std.testing.expect(
        std.mem.indexOf(u8, hello, ws_discovery_action_hello) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bye, ws_discovery_action_bye) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            hello,
            "<a:To s:mustUnderstand=\"1\">" ++ ws_discovery_to,
        ) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            hello,
            "<d:AppSequence InstanceId=\"1\"",
        ) != null,
    );
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            bye,
            "<d:AppSequence InstanceId=\"1\"",
        ) != null,
    );
}

test "ONVIF HTTP and SOAP errors use bounded statuses and faults" {
    const allocator = std.testing.allocator;
    var service = try OnvifService.init(
        allocator,
        testConfig(),
        testSeed(),
        1,
    );
    defer service.deinit();
    var method_response = try service.handleHttp(
        allocator,
        .{ .method = .GET, .target = device_service_path },
        1,
        0,
    );
    defer method_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 405), method_response.status);
    try std.testing.expectEqualStrings(
        "POST",
        findHeader(&method_response, "Allow").?,
    );
    var path_response = try service.handleHttp(
        allocator,
        .{ .method = .POST, .target = "/unknown" },
        2,
        0,
    );
    defer path_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 404), path_response.status);
    var content_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = "application/json",
            .body = "{}",
        },
        3,
        0,
    );
    defer content_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 415), content_response.status);
    var malformed_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = "<broken",
        },
        4,
        0,
    );
    defer malformed_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), malformed_response.status);
    const unsupported_body = try soapRequest(
        allocator,
        "<tds:CreateUsers xmlns:tds=\"" ++ xml.ns_onvif_device ++ "\"/>",
    );
    defer allocator.free(unsupported_body);
    var unsupported_response = try service.handleHttp(
        allocator,
        .{
            .method = .POST,
            .target = device_service_path,
            .content_type = soap_content_type,
            .body = unsupported_body,
        },
        5,
        0,
    );
    defer unsupported_response.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 500), unsupported_response.status);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            unsupported_response.body,
            "ter:ActionNotSupported",
        ) != null,
    );
    try std.testing.expectEqual(@as(u64, 1), service.stats().soap_faults);
}
