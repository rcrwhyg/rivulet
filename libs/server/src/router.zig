const std = @import("std");
const core = @import("rivulet-core");
const config_mod = @import("rivulet-config");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const observability = @import("rivulet-observability");
const http = @import("http.zig");
const registry_mod = @import("registry.zig");
const metrics_source = @import("metrics_source.zig");
const webrtc_http_signaling = @import("webrtc_http_signaling.zig");
const webrtc_udp_listener = @import("webrtc_udp_listener.zig");
const webrtc_session = @import("webrtc_session.zig");
const rivulet_sdp = @import("rivulet_sdp");

pub const HttpRequest = http.HttpRequest;
pub const Response = http.Response;

const Stringify = std.json.Stringify;

pub const ControlError = std.mem.Allocator.Error ||
    metrics_source.RefreshError || observability.MetricHistoryError ||
    error{WriteFailed};
pub const ControlFault = error{AuditCapacity};

const MetricsHistoryBinding = struct {
    history: *observability.MetricHistory,
    clock: observability.MetricHistoryClock,
};

pub const ListenerMetricsRefreshHook =
    *const fn (*anyopaque, *observability.MetricRegistry) metrics_source.RefreshError!void;

const ListenerMetricsBinding = struct {
    context: *anyopaque,
    refresh: ListenerMetricsRefreshHook,
};

pub const openapi_json =
    \\{
    \\  "openapi": "3.1.0",
    \\  "info": {"title": "Rivulet Control API", "version": "0.1"},
    \\  "paths": {
    \\    "/v0/health": {"get": {"operationId": "getHealth"}},
    \\    "/v0/capabilities": {"get": {"operationId": "getCapabilities"}},
    \\    "/v0/streams": {
    \\      "get": {"operationId": "listStreams"},
    \\      "post": {"operationId": "createStream"}
    \\    },
    \\    "/v0/streams/{stream_id}": {
    \\      "get": {"operationId": "getStream"},
    \\      "patch": {"operationId": "updateStream"},
    \\      "delete": {"operationId": "deleteStream"}
    \\    },
    \\    "/v0/streams/{stream_id}/consumers": {"post": {"operationId": "createConsumer"}},
    \\    "/v0/sessions/{session_id}": {"delete": {"operationId": "closeSession"}},
    \\    "/v0/events": {"get": {"operationId": "listEvents"}},
    \\    "/v0/audit": {"get": {"operationId": "listAuditRecords"}},
    \\    "/v0/shutdown": {"post": {"operationId": "requestShutdown"}},
    \\    "/v0/metrics": {"get": {"operationId": "getMetrics"}},
    \\    "/v0/metrics/history": {"get": {"operationId": "listMetricHistory"}},
    \\    "/v0/metrics/history/export": {"get": {"operationId": "exportMetricHistory"}},
    \\    "/v0/metrics/history/import": {"post": {"operationId": "importMetricHistory"}}
    \\  },
    \\  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
    \\}
;

pub const ControlServer = struct {
    allocator: std.mem.Allocator,
    config: *const config_mod.Config,
    registry: *registry_mod.Registry,
    events: *observability.EventBus,
    metrics: *observability.MetricRegistry,
    protocol_metrics: ?*metrics_source.ProtocolMetricsRegistry = null,
    metrics_history: ?MetricsHistoryBinding = null,
    audit: ?*observability.AuditLog = null,
    listener_metrics: ?ListenerMetricsBinding = null,
    web_rtc_signaling: ?*webrtc_http_signaling.WebRtcHttpSignaling = null,
    request_count: u64 = 0,
    error_count: u64 = 0,
    shutdown_requested: std.atomic.Value(bool) = .init(false),

    pub fn init(
        allocator: std.mem.Allocator,
        config: *const config_mod.Config,
        registry: *registry_mod.Registry,
        events: *observability.EventBus,
        metrics: *observability.MetricRegistry,
    ) ControlServer {
        return .{
            .allocator = allocator,
            .config = config,
            .registry = registry,
            .events = events,
            .metrics = metrics,
        };
    }

    pub fn setProtocolMetrics(
        self: *ControlServer,
        protocol_metrics: *metrics_source.ProtocolMetricsRegistry,
    ) void {
        self.protocol_metrics = protocol_metrics;
    }

    pub fn setMetricsHistory(
        self: *ControlServer,
        history: *observability.MetricHistory,
        clock: observability.MetricHistoryClock,
    ) void {
        self.metrics_history = .{
            .history = history,
            .clock = clock,
        };
    }

    pub fn setListenerMetrics(
        self: *ControlServer,
        context: *anyopaque,
        refresh: ListenerMetricsRefreshHook,
    ) void {
        self.listener_metrics = .{
            .context = context,
            .refresh = refresh,
        };
    }

    pub fn setWebRtcSignaling(
        self: *ControlServer,
        signaling: *webrtc_http_signaling.WebRtcHttpSignaling,
    ) void {
        self.web_rtc_signaling = signaling;
    }

    pub fn handle(self: *ControlServer, request: HttpRequest) ControlError!Response {
        self.request_count += 1;
        try self.syncMetrics();
        const path = request.path();
        const is_webrtc_path = std.mem.startsWith(u8, path, "/v0/whip/") or
            std.mem.startsWith(u8, path, "/v0/whep/");
        if (std.mem.eql(u8, request.path(), "/v0/health")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.healthResponse();
        }
        if (std.mem.eql(u8, request.path(), "/v0/capabilities")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.capabilitiesResponse();
        }
        if (std.mem.eql(u8, request.path(), "/v0/openapi.json")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.jsonResponse(200, openapi_json);
        }
        if (std.mem.eql(u8, request.path(), "/v0/config.schema.json")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.jsonResponse(200, config_mod.json_schema);
        }
        if (request.method == .OPTIONS and is_webrtc_path) {
            var response = try self.handleWebRtcSignaling(
                request,
                path["/v0/".len..],
            );
            applyWebRtcCors(request, &response);
            return response;
        }
        if (try self.authorize(request.authorization)) |status| {
            const code: ErrorCode = if (status == 401) .unauthorized else .forbidden;
            self.recordAudit(.authorization_failed, .denied, null, "bearer authorization failed", request) catch return self.auditError();
            var response = try self.errorResponse(
                code,
                request,
                "control API authorization failed",
                false,
            );
            if (is_webrtc_path) applyWebRtcCors(request, &response);
            return response;
        }

        if (!std.mem.startsWith(u8, path, "/v0/")) return self.errorResponse(.not_found, request, "unknown route", false);
        const route = path["/v0/".len..];

        if (is_webrtc_path) {
            var response = try self.handleWebRtcSignaling(request, route);
            applyWebRtcCors(request, &response);
            return response;
        }

        if (std.mem.eql(u8, route, "streams")) {
            switch (request.method) {
                .GET => return self.streamsResponse(),
                .POST => return self.createStream(request),
                else => return self.errorResponse(.method_not_allowed, request, "method not allowed", false),
            }
        }
        if (std.mem.eql(u8, route, "events")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.eventsResponse(request.query());
        }
        if (std.mem.eql(u8, route, "metrics")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.metricsResponse();
        }
        if (std.mem.eql(u8, route, "metrics/history")) {
            if (request.method != .GET) {
                return self.errorResponse(
                    .method_not_allowed,
                    request,
                    "method not allowed",
                    false,
                );
            }
            return self.metricsHistoryResponse(request);
        }
        if (std.mem.eql(u8, route, "metrics/history/export")) {
            if (request.method != .GET) {
                return self.errorResponse(
                    .method_not_allowed,
                    request,
                    "method not allowed",
                    false,
                );
            }
            return self.metricsHistoryExportResponse(request);
        }
        if (std.mem.eql(u8, route, "metrics/history/import")) {
            if (request.method != .POST) {
                return self.errorResponse(
                    .method_not_allowed,
                    request,
                    "method not allowed",
                    false,
                );
            }
            return self.metricsHistoryImportResponse(request);
        }
        if (std.mem.eql(u8, route, "audit")) {
            if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            return self.auditResponse();
        }
        if (std.mem.eql(u8, route, "shutdown")) {
            if (request.method != .POST) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            if (!self.config.control.allow_shutdown) {
                self.recordAudit(.shutdown_request, .denied, null, "shutdown endpoint disabled", request) catch return self.auditError();
                return self.errorResponse(.policy_denied, request, "shutdown endpoint is disabled", false);
            }
            self.recordAudit(.shutdown_request, .success, null, "graceful shutdown requested", request) catch return self.auditError();
            self.shutdown_requested.store(true, .release);
            return self.jsonResponse(202, "{\"shutdown\":true}");
        }

        const segments = splitPath(route);
        if (segments.length >= 2 and std.mem.eql(u8, segments.get(0), "streams")) {
            const stream = self.registry.streamByIdText(segments.get(1)) catch |err| switch (err) {
                error.InvalidArgument => return self.errorResponse(.bad_request, request, "invalid stream id", false),
                error.StreamNotFound => return self.errorResponse(.stream_not_found, request, "stream does not exist", false),
                else => return error.OutOfMemory,
            };
            if (segments.length == 2) {
                switch (request.method) {
                    .GET => return self.streamResponse(stream),
                    .PATCH => return self.patchStream(request, stream.id),
                    .DELETE => {
                        const deleted_key = stream.key;
                        self.registry.deleteStream(stream.id, nowNs()) catch |err| return self.registryErrorResponse(err, request);
                        self.recordAudit(.stream_delete, .success, deleted_key, "stream deleted", request) catch return self.auditError();
                        try self.syncMetrics();
                        return self.jsonResponse(200, "{\"deleted\":true}");
                    },
                    else => return self.errorResponse(.method_not_allowed, request, "method not allowed", false),
                }
            }
            if (segments.length == 3 and std.mem.eql(u8, segments.get(2), "tracks")) {
                if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
                return self.tracksResponse(stream);
            }
            if (segments.length == 3 and std.mem.eql(u8, segments.get(2), "sessions")) {
                if (request.method != .GET) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
                return self.sessionsResponse(stream.id);
            }
            if (segments.length == 3 and std.mem.eql(u8, segments.get(2), "consumers")) {
                if (request.method != .POST) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
                const session = self.registry.openSession(.{
                    .stream_id = stream.id,
                    .role = .consumer,
                    .protocol = .control,
                }, nowNs()) catch |err| return self.registryErrorResponse(err, request);
                self.recordAudit(.session_open, .success, stream.key, "control consumer opened", request) catch return self.auditError();
                try self.syncMetrics();
                return self.sessionResponse(session);
            }
        }
        if (segments.length == 2 and std.mem.eql(u8, segments.get(0), "sessions")) {
            const id = core.StableId.parseCanonical(segments.get(1)) catch
                return self.errorResponse(.bad_request, request, "invalid session id", false);
            if (request.method != .DELETE) return self.errorResponse(.method_not_allowed, request, "method not allowed", false);
            self.registry.closeSession(id, nowNs()) catch |err| return self.registryErrorResponse(err, request);
            self.recordAudit(.session_close, .success, null, "control session closed", request) catch return self.auditError();
            try self.syncMetrics();
            return self.jsonResponse(200, "{\"closed\":true}");
        }

        return self.errorResponse(.not_found, request, "unknown route", false);
    }

    fn handleWebRtcSignaling(
        self: *ControlServer,
        request: HttpRequest,
        route: []const u8,
    ) ControlError!Response {
        const segments = splitPath(route);
        if (segments.length < 2) {
            return self.errorResponse(.not_found, request, "unknown route", false);
        }
        const is_whip = std.mem.eql(u8, segments.get(0), "whip");
        const is_whep = std.mem.eql(u8, segments.get(0), "whep");
        if (!is_whip and !is_whep) {
            return self.errorResponse(.not_found, request, "unknown route", false);
        }
        const signaling = self.web_rtc_signaling orelse return self.errorResponse(
            .not_found,
            request,
            "WebRTC HTTP signaling is not enabled",
            false,
        );
        const stream = self.registry.streamByIdText(segments.get(1)) catch |err| switch (err) {
            error.InvalidArgument => return self.errorResponse(.bad_request, request, "invalid stream id", false),
            error.StreamNotFound => return self.errorResponse(.stream_not_found, request, "stream does not exist", false),
            else => return error.OutOfMemory,
        };

        if (segments.length == 2) {
            switch (request.method) {
                .OPTIONS, .GET, .HEAD => {
                    return self.webRtcDiscoveryResponse(
                        is_whep,
                        true,
                        request.method == .OPTIONS,
                    );
                },
                .POST => {
                    if (!isSdp(request.content_type)) {
                        return self.errorResponse(
                            .unsupported_media_type,
                            request,
                            "application/sdp required",
                            false,
                        );
                    }
                    const role: crypto.webrtc_signaling.SignalingRole =
                        if (is_whip) .publish else .play;
                    var result = signaling.handleOffer(
                        self.allocator,
                        stream.id,
                        role,
                        request.body,
                        nowNs(),
                    ) catch |err| return self.webRtcSignalingErrorResponse(err, request);
                    errdefer self.allocator.free(result.answer);

                    var id_buffer: [36]u8 = undefined;
                    var id_writer: std.Io.Writer = .fixed(&id_buffer);
                    result.resource_id.format(&id_writer) catch
                        return error.WriteFailed;
                    const location = try std.fmt.allocPrint(
                        self.allocator,
                        "/v0/{s}/{s}/{s}",
                        .{
                            segments.get(0),
                            segments.get(1),
                            id_writer.buffered(),
                        },
                    );
                    errdefer self.allocator.free(location);
                    const etag = try strongEtag(
                        self.allocator,
                        result.resource_id,
                    );
                    errdefer self.allocator.free(etag);
                    self.syncMetrics() catch |err| {
                        _ = signaling.close(result.resource_id, nowNs()) catch false;
                        return err;
                    };
                    return .{
                        .status = 201,
                        .content_type = "application/sdp",
                        .body = result.answer,
                        .location = location,
                        .etag = etag,
                    };
                },
                else => return self.errorResponse(
                    .method_not_allowed,
                    request,
                    "method not allowed",
                    false,
                ),
            }
        }

        if (segments.length == 3) {
            const resource_id = core.StableId.parseCanonical(segments.get(2)) catch
                return self.errorResponse(.bad_request, request, "invalid WebRTC resource id", false);
            switch (request.method) {
                .OPTIONS, .GET, .HEAD => {
                    if (!signaling.hasResource(resource_id)) {
                        return self.errorResponse(
                            .not_found,
                            request,
                            "WebRTC resource does not exist",
                            false,
                        );
                    }
                    return self.webRtcDiscoveryResponse(
                        is_whep,
                        false,
                        request.method == .OPTIONS,
                    );
                },
                .PATCH => {
                    return self.handleWebRtcPatch(
                        request,
                        signaling,
                        resource_id,
                        is_whep,
                    );
                },
                .DELETE => {
                    const closed = signaling.close(resource_id, nowNs()) catch |err|
                        return self.webRtcSignalingErrorResponse(err, request);
                    if (!closed) {
                        return self.errorResponse(
                            .not_found,
                            request,
                            "WebRTC resource does not exist",
                            false,
                        );
                    }
                    try self.syncMetrics();
                    return self.jsonResponse(200, "{\"closed\":true}");
                },
                else => return self.errorResponse(
                    .method_not_allowed,
                    request,
                    "method not allowed",
                    false,
                ),
            }
        }

        return self.errorResponse(.not_found, request, "unknown route", false);
    }

    fn handleWebRtcPatch(
        self: *ControlServer,
        request: HttpRequest,
        signaling: *webrtc_http_signaling.WebRtcHttpSignaling,
        resource_id: core.StableId,
        is_whep: bool,
    ) ControlError!Response {
        if (!isTrickleContentType(request.content_type)) {
            if (is_whep and isSdp(request.content_type)) {
                return self.errorResponse(
                    .unprocessable_content,
                    request,
                    "WHEP server counter-offer flow is not supported",
                    false,
                );
            }
            return self.errorResponse(
                .unsupported_media_type,
                request,
                "application/trickle-ice-sdpfrag required",
                false,
            );
        }
        if (!signaling.hasResource(resource_id)) {
            return self.errorResponse(
                .not_found,
                request,
                "WebRTC resource does not exist",
                false,
            );
        }
        if (request.if_match.len == 0) {
            return self.errorResponse(
                .precondition_required,
                request,
                "If-Match header required",
                false,
            );
        }
        const expected_etag = try strongEtag(self.allocator, resource_id);
        defer self.allocator.free(expected_etag);
        if (!ifMatchSatisfied(request.if_match, expected_etag)) {
            return self.errorResponse(
                .precondition_failed,
                request,
                "If-Match does not match the ICE session",
                false,
            );
        }
        const applied = signaling.applyTrickleIce(
            resource_id,
            request.body,
        ) catch |err| return self.webRtcSignalingErrorResponse(err, request);
        if (!applied) {
            return self.errorResponse(
                .not_found,
                request,
                "WebRTC resource does not exist",
                false,
            );
        }
        return self.emptyResponse(204, "");
    }

    fn webRtcDiscoveryResponse(
        self: *ControlServer,
        is_whep: bool,
        endpoint: bool,
        preflight: bool,
    ) ControlError!Response {
        var response = try self.emptyResponse(
            200,
            if (is_whep and !preflight) "application/sdp" else "",
        );
        if (preflight) {
            response.accept_post = "application/sdp";
            response.allow = if (endpoint)
                "OPTIONS, POST, GET, HEAD"
            else
                "OPTIONS, GET, HEAD, PATCH, DELETE";
        }
        if (is_whep) response.link = whep_profile_link;
        return response;
    }

    fn emptyResponse(
        self: *ControlServer,
        status: u16,
        content_type: []const u8,
    ) ControlError!Response {
        const body = try self.allocator.alloc(u8, 0);
        return .{
            .status = status,
            .content_type = content_type,
            .body = body,
        };
    }

    pub fn authorizeRequest(self: *ControlServer, authorization: []const u8) ControlError!?u16 {
        return self.authorize(authorization);
    }

    pub fn isEventStreamPath(path: []const u8) bool {
        return std.mem.eql(u8, path, "/v0/events/stream");
    }

    pub fn requestShutdown(self: *ControlServer) void {
        self.shutdown_requested.store(true, .release);
    }

    pub fn isShutdownRequested(self: *const ControlServer) bool {
        return self.shutdown_requested.load(.acquire);
    }

    fn authorize(self: *ControlServer, authorization: []const u8) (std.mem.Allocator.Error || error{WriteFailed})!?u16 {
        if (!self.config.control.enabled) return null;
        const prefix = "Bearer ";
        if (authorization.len <= prefix.len or !std.mem.eql(u8, authorization[0..prefix.len], prefix)) return 401;
        const supplied = authorization[prefix.len..];
        const expected = self.config.control.auth_token;
        if (supplied.len != expected.len) return 401;
        var mismatch: u8 = 0;
        for (supplied, expected) |left, right| mismatch |= left ^ right;
        return if (mismatch == 0) null else 401;
    }

    fn healthResponse(self: *ControlServer) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        const writer = &output.writer;
        writer.print(
            "{{\"status\":\"ok\",\"version\":\"{s}\",\"schema_version\":{d},\"uptime_started_ns\":{d}}}",
            .{ core.version, config_mod.schema_version, self.startedNs() },
        ) catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn startedNs(self: *const ControlServer) u64 {
        // The sans-I/O core does not read a wallclock directly. Runner-provided
        // clock data can replace this deterministic zero in a future runner.
        _ = self;
        return 0;
    }

    fn capabilitiesResponse(self: *ControlServer) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        const writer = &output.writer;
        writer.print(
            "{{\"control_api\":\"v0\",\"media_core\":\"{s}\",\"net_core\":\"{s}\",\"streaming_protocols\":[],\"codec_transcoding\":false}}",
            .{ media.version, net.version },
        ) catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn streamsResponse(self: *ControlServer) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginArray() catch return error.WriteFailed;
        for (self.registry.streams.items) |*stream| writeStream(&json, stream) catch return error.WriteFailed;
        json.endArray() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn streamResponse(self: *ControlServer, stream: *const registry_mod.StreamRecord) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        writeStream(&json, stream) catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn tracksResponse(self: *ControlServer, stream: *const registry_mod.StreamRecord) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginArray() catch return error.WriteFailed;
        for (stream.tracks.items) |*track| writeTrack(&json, track) catch return error.WriteFailed;
        json.endArray() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn sessionsResponse(self: *ControlServer, stream_id: core.StableId) ControlError!Response {
        var sessions: std.ArrayListUnmanaged(registry_mod.SessionRecord) = .empty;
        defer sessions.deinit(self.allocator);
        try self.registry.sessionsForStream(stream_id, &sessions, self.allocator);
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginArray() catch return error.WriteFailed;
        for (sessions.items) |*session| writeSession(&json, session) catch return error.WriteFailed;
        json.endArray() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn sessionResponse(self: *ControlServer, session: *const registry_mod.SessionRecord) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        writeSession(&json, session) catch return error.WriteFailed;
        return finishJson(201, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn eventsResponse(self: *ControlServer, query: []const u8) ControlError!Response {
        var cursor: u64 = 0;
        var parameter_iterator = std.mem.splitScalar(u8, query, '&');
        while (parameter_iterator.next()) |parameter| {
            var pair = std.mem.splitScalar(u8, parameter, '=');
            const key = pair.next() orelse continue;
            const value = pair.next() orelse continue;
            if (std.mem.eql(u8, key, "cursor")) {
                cursor = std.fmt.parseInt(u64, value, 10) catch 0;
            }
        }
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginObject() catch return error.WriteFailed;
        json.objectField("events") catch return error.WriteFailed;
        json.beginArray() catch return error.WriteFailed;
        for (self.events.events.items) |*event| {
            if (event.sequence <= cursor) continue;
            json.beginObject() catch return error.WriteFailed;
            json.objectField("sequence") catch return error.WriteFailed;
            json.write(event.sequence) catch return error.WriteFailed;
            json.objectField("id") catch return error.WriteFailed;
            writeId(&json, event.id) catch return error.WriteFailed;
            json.objectField("type") catch return error.WriteFailed;
            json.write(event.event_type.label()) catch return error.WriteFailed;
            json.objectField("subject") catch return error.WriteFailed;
            json.beginObject() catch return error.WriteFailed;
            json.objectField("tenant") catch return error.WriteFailed;
            json.write(event.subject.tenantSlice()) catch return error.WriteFailed;
            json.objectField("namespace") catch return error.WriteFailed;
            json.write(event.subject.namespaceSlice()) catch return error.WriteFailed;
            json.objectField("stream_id") catch return error.WriteFailed;
            json.write(event.subject.streamIdSlice()) catch return error.WriteFailed;
            json.endObject() catch return error.WriteFailed;
            json.objectField("at_ns") catch return error.WriteFailed;
            json.write(event.at_ns) catch return error.WriteFailed;
            json.objectField("detail") catch return error.WriteFailed;
            json.write(event.detailSlice()) catch return error.WriteFailed;
            json.endObject() catch return error.WriteFailed;
        }
        json.endArray() catch return error.WriteFailed;
        json.objectField("cursor") catch return error.WriteFailed;
        json.write(self.events.latestSequence()) catch return error.WriteFailed;
        json.endObject() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn createStream(self: *ControlServer, request: HttpRequest) ControlError!Response {
        if (!isJson(request.content_type)) return self.errorResponse(.unsupported_media_type, request, "application/json required", false);
        const TrackDocument = struct {
            id: []const u8,
            kind: media.TrackKind,
            codec: media.Codec,
            clock_rate: u32,
            payload_format: []const u8,
        };
        const Document = struct {
            tenant: []const u8,
            namespace: []const u8,
            stream_id: []const u8,
            tracks: []const TrackDocument = &.{},
        };
        const parsed = std.json.parseFromSlice(Document, self.allocator, request.body, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.errorResponse(.bad_request, request, "invalid stream JSON", false),
        };
        defer parsed.deinit();
        var tracks: std.ArrayListUnmanaged(registry_mod.TrackInput) = .empty;
        defer tracks.deinit(self.allocator);
        try tracks.ensureTotalCapacity(self.allocator, parsed.value.tracks.len);
        for (parsed.value.tracks) |track| tracks.appendAssumeCapacity(.{
            .id = track.id,
            .kind = track.kind,
            .codec = track.codec,
            .clock_rate = track.clock_rate,
            .payload_format = track.payload_format,
        });
        const stream = self.registry.createStream(.{
            .key = .{
                .tenant = parsed.value.tenant,
                .namespace = parsed.value.namespace,
                .stream_id = parsed.value.stream_id,
            },
            .tracks = tracks.items,
        }, nowNs()) catch |err| return self.registryErrorResponse(err, request);
        self.recordAudit(.stream_create, .success, stream.key, "logical stream created", request) catch return self.auditError();
        try self.syncMetrics();
        return self.streamResponseCreated(stream);
    }

    fn streamResponseCreated(self: *ControlServer, stream: *const registry_mod.StreamRecord) ControlError!Response {
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        writeStream(&json, stream) catch return error.WriteFailed;
        return finishJson(201, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn patchStream(self: *ControlServer, request: HttpRequest, stream_id: core.StableId) ControlError!Response {
        if (!isJson(request.content_type)) return self.errorResponse(.unsupported_media_type, request, "application/json required", false);
        const Document = struct { state: registry_mod.StreamState };
        const parsed = std.json.parseFromSlice(Document, self.allocator, request.body, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.errorResponse(.bad_request, request, "invalid stream patch JSON", false),
        };
        defer parsed.deinit();
        self.registry.setStreamState(stream_id, parsed.value.state, nowNs()) catch |err|
            return self.registryErrorResponse(err, request);
        const stream = self.registry.streamById(stream_id) orelse
            return self.errorResponse(.stream_not_found, request, "stream does not exist", false);
        self.recordAudit(.stream_update, .success, stream.key, @tagName(parsed.value.state), request) catch return self.auditError();
        try self.syncMetrics();
        return self.streamResponse(stream);
    }

    fn registryErrorResponse(
        self: *ControlServer,
        err: core.Error,
        request: HttpRequest,
    ) ControlError!Response {
        return switch (err) {
            error.InvalidArgument => self.errorResponse(.bad_request, request, "invalid request", false),
            error.InvalidState => self.errorResponse(.conflict, request, "resource state conflicts", false),
            error.StreamNotFound => self.errorResponse(.stream_not_found, request, "stream does not exist", false),
            error.SessionNotFound => self.errorResponse(.session_not_found, request, "session does not exist", false),
            error.OutOfCapacity => self.errorResponse(.capacity_exceeded, request, "configured capacity exceeded", true),
            error.PolicyDenied => self.errorResponse(.policy_denied, request, "policy denied", false),
            error.OutOfMemory => error.OutOfMemory,
            else => self.errorResponse(.internal_error, request, "control operation failed", true),
        };
    }

    fn webRtcSignalingErrorResponse(
        self: *ControlServer,
        err: webrtc_http_signaling.Error,
        request: HttpRequest,
    ) ControlError!Response {
        return switch (err) {
            error.InvalidArgument,
            error.InvalidConfig,
            error.ProtocolViolation,
            error.UnsupportedProtocol,
            error.UnsupportedFingerprint,
            error.TooManyTracks,
            error.DuplicateMid,
            error.InvalidIceCredential,
            error.InvalidFingerprint,
            error.InvalidMid,
            error.InvalidRtpMap,
            error.InvalidCandidate,
            error.InvalidExtension,
            error.InvalidCredential,
            error.InvalidTrickleFragment,
            => self.errorResponse(
                .bad_request,
                request,
                "invalid WebRTC signaling request",
                false,
            ),
            error.UnsupportedCodec,
            error.IceRestartUnsupported,
            => self.errorResponse(
                .unprocessable_content,
                request,
                "WebRTC signaling semantics are not supported",
                false,
            ),
            error.UnexpectedState,
            error.InvalidState,
            => self.errorResponse(
                .conflict,
                request,
                "WebRTC resource state conflict",
                false,
            ),
            error.OutOfCapacity => self.errorResponse(
                .capacity_exceeded,
                request,
                "configured capacity exceeded",
                true,
            ),
            error.PolicyDenied => self.errorResponse(
                .policy_denied,
                request,
                "policy denied",
                false,
            ),
            error.StreamNotFound => self.errorResponse(
                .stream_not_found,
                request,
                "stream does not exist",
                false,
            ),
            error.ResourceNotFound => self.errorResponse(
                .not_found,
                request,
                "WebRTC resource does not exist",
                false,
            ),
            error.OutOfMemory => error.OutOfMemory,
            else => self.errorResponse(
                .internal_error,
                request,
                "WebRTC signaling failed",
                true,
            ),
        };
    }

    fn syncMetrics(self: *ControlServer) ControlError!void {
        try self.metrics.setCounter("rivulet_control_requests_total", "Control API requests received.", self.request_count);
        try self.metrics.setCounter("rivulet_control_errors_total", "Control API error responses.", self.error_count);
        try self.metrics.setGauge("rivulet_streams", "Active logical streams.", @floatFromInt(self.registry.streamCount()));
        try self.metrics.setGauge("rivulet_sessions", "Active control sessions.", @floatFromInt(self.registry.sessionCount()));
        if (self.audit) |audit| {
            try self.metrics.setGauge("rivulet_audit_records", "Structured audit records retained.", @floatFromInt(audit.len()));
        }
    }

    fn metricsResponse(self: *ControlServer) ControlError!Response {
        var scrape_metrics = observability.MetricRegistry.init(self.allocator);
        defer scrape_metrics.deinit();
        try scrape_metrics.copyFrom(self.metrics);
        const source_count = if (self.protocol_metrics) |sources|
            try sources.refreshAll(&scrape_metrics)
        else
            0;
        if (self.listener_metrics) |binding| {
            try binding.refresh(binding.context, &scrape_metrics);
        }
        try scrape_metrics.setGauge(
            "rivulet_protocol_metric_sources",
            "Active protocol metrics sources refreshed for this scrape.",
            @floatFromInt(source_count),
        );
        try scrape_metrics.setGauge(
            "rivulet_listener_metric_sources",
            "Listener-level metric sources refreshed for this scrape.",
            @floatFromInt(@intFromBool(self.listener_metrics != null)),
        );
        if (self.metrics_history) |binding| {
            const sequence = try binding.history.capture(&scrape_metrics, binding.clock.read());
            try scrape_metrics.setGauge(
                "rivulet_metric_history_last_sequence",
                "Sequence number of the most recently captured metrics snapshot.",
                @floatFromInt(sequence),
            );
            try scrape_metrics.setGauge(
                "rivulet_metric_history_snapshots",
                "Metric snapshots retained in bounded history.",
                @floatFromInt(binding.history.count()),
            );
            try scrape_metrics.setGauge(
                "rivulet_metric_history_bytes",
                "Encoded bytes retained in bounded metric history.",
                @floatFromInt(binding.history.byteSize()),
            );
        }
        const body = try scrape_metrics.renderPrometheus(self.allocator);
        return .{
            .status = 200,
            .content_type = "text/plain; version=0.0.4",
            .body = body,
        };
    }

    fn metricsHistoryResponse(
        self: *ControlServer,
        request: HttpRequest,
    ) ControlError!Response {
        const binding = self.metrics_history orelse return self.errorResponse(
            .not_found,
            request,
            "metrics history is not enabled",
            false,
        );
        const history = binding.history;
        const limit = metricsHistoryLimit(request.query(), history.count()) catch {
            return self.errorResponse(
                .bad_request,
                request,
                "limit must be between 1 and 4096",
                false,
            );
        };
        const start = history.count() - limit;
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginObject() catch return error.WriteFailed;
        json.objectField("snapshots") catch return error.WriteFailed;
        json.beginArray() catch return error.WriteFailed;
        for (history.snapshots.items[start..]) |*snapshot| {
            json.beginObject() catch return error.WriteFailed;
            json.objectField("sequence") catch return error.WriteFailed;
            json.write(snapshot.sequence) catch return error.WriteFailed;
            json.objectField("captured_at_ns") catch return error.WriteFailed;
            json.write(snapshot.captured_at_ns) catch return error.WriteFailed;
            json.objectField("metrics") catch return error.WriteFailed;
            json.beginArray() catch return error.WriteFailed;
            for (snapshot.metrics) |metric| {
                json.beginObject() catch return error.WriteFailed;
                json.objectField("name") catch return error.WriteFailed;
                json.write(metric.name) catch return error.WriteFailed;
                json.objectField("kind") catch return error.WriteFailed;
                json.write(@tagName(metric.kind)) catch return error.WriteFailed;
                json.objectField("value") catch return error.WriteFailed;
                json.write(metric.value) catch return error.WriteFailed;
                json.endObject() catch return error.WriteFailed;
            }
            json.endArray() catch return error.WriteFailed;
            json.endObject() catch return error.WriteFailed;
        }
        json.endArray() catch return error.WriteFailed;
        json.objectField("count") catch return error.WriteFailed;
        json.write(limit) catch return error.WriteFailed;
        json.objectField("total") catch return error.WriteFailed;
        json.write(history.count()) catch return error.WriteFailed;
        json.objectField("encoded_bytes") catch return error.WriteFailed;
        json.write(history.byteSize()) catch return error.WriteFailed;
        json.endObject() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn metricsHistoryExportResponse(
        self: *ControlServer,
        request: HttpRequest,
    ) ControlError!Response {
        const binding = self.metrics_history orelse return self.errorResponse(
            .not_found,
            request,
            "metrics history is not enabled",
            false,
        );
        const body = try binding.history.encodeAll(self.allocator);
        return .{
            .status = 200,
            .content_type = "application/octet-stream",
            .body = body,
        };
    }

    fn metricsHistoryImportResponse(
        self: *ControlServer,
        request: HttpRequest,
    ) ControlError!Response {
        const binding = if (self.metrics_history) |*value|
            value
        else
            return self.errorResponse(
                .not_found,
                request,
                "metrics history is not enabled",
                false,
            );
        if (!isOctetStream(request.content_type)) {
            return self.errorResponse(
                .unsupported_media_type,
                request,
                "content type must be application/octet-stream",
                false,
            );
        }
        const imported = observability.MetricHistory.decodeAll(
            binding.history.allocator,
            request.body,
            binding.history.config,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.errorResponse(
                .bad_request,
                request,
                "invalid metric history",
                false,
            ),
        };
        binding.history.deinit();
        binding.history.* = imported;
        const latest_sequence = if (binding.history.latest()) |snapshot|
            snapshot.sequence
        else
            0;
        const body = try std.fmt.allocPrint(
            self.allocator,
            "{{\"imported\":true,\"snapshots\":{d},\"last_sequence\":{d}}}",
            .{ binding.history.count(), latest_sequence },
        );
        return finishJson(200, body);
    }

    fn auditResponse(self: *ControlServer) ControlError!Response {
        const audit = self.audit orelse return self.jsonResponse(200, "{\"records\":[],\"cursor\":0}");
        var output: std.Io.Writer.Allocating = .init(self.allocator);
        defer output.deinit();
        var json: Stringify = .{ .writer = &output.writer, .options = .{} };
        json.beginObject() catch return error.WriteFailed;
        json.objectField("records") catch return error.WriteFailed;
        json.beginArray() catch return error.WriteFailed;
        for (audit.records.items) |*record| {
            json.beginObject() catch return error.WriteFailed;
            json.objectField("sequence") catch return error.WriteFailed;
            json.write(record.sequence) catch return error.WriteFailed;
            json.objectField("operation") catch return error.WriteFailed;
            json.write(record.operation.label()) catch return error.WriteFailed;
            json.objectField("result") catch return error.WriteFailed;
            json.write(@tagName(record.result)) catch return error.WriteFailed;
            json.objectField("request_id") catch return error.WriteFailed;
            json.write(record.request_id) catch return error.WriteFailed;
            json.objectField("at_ns") catch return error.WriteFailed;
            json.write(record.at_ns) catch return error.WriteFailed;
            json.objectField("subject") catch return error.WriteFailed;
            json.beginObject() catch return error.WriteFailed;
            json.objectField("tenant") catch return error.WriteFailed;
            json.write(record.subject.tenantSlice()) catch return error.WriteFailed;
            json.objectField("namespace") catch return error.WriteFailed;
            json.write(record.subject.namespaceSlice()) catch return error.WriteFailed;
            json.objectField("stream_id") catch return error.WriteFailed;
            json.write(record.subject.streamIdSlice()) catch return error.WriteFailed;
            json.endObject() catch return error.WriteFailed;
            json.objectField("detail") catch return error.WriteFailed;
            json.write(record.detailSlice()) catch return error.WriteFailed;
            json.endObject() catch return error.WriteFailed;
        }
        json.endArray() catch return error.WriteFailed;
        json.objectField("cursor") catch return error.WriteFailed;
        json.write(audit.latestSequence()) catch return error.WriteFailed;
        json.endObject() catch return error.WriteFailed;
        return finishJson(200, output.toOwnedSlice() catch return error.OutOfMemory);
    }

    fn recordAudit(
        self: *ControlServer,
        operation: observability.AuditOperation,
        result: observability.AuditResult,
        stream_key: ?media.StreamKey,
        detail: []const u8,
        request: HttpRequest,
    ) (ControlError || ControlFault)!void {
        const audit = self.audit orelse return;
        _ = request;
        const subject = if (stream_key) |key|
            observability.EventSubject.init(key.tenant, key.namespace, key.stream_id) catch
                return error.WriteFailed
        else
            observability.EventSubject.init("rivulet", "control", "server") catch
                return error.WriteFailed;
        _ = audit.record(operation, result, subject, detail, self.request_count, nowNs()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.OutOfCapacity => return error.AuditCapacity,
            error.NameTooLong => return error.WriteFailed,
        };
    }

    fn auditError(self: *ControlServer) ControlError!Response {
        self.error_count += 1;
        try self.syncMetrics();
        const body = try std.fmt.allocPrint(
            self.allocator,
            "{{\"error\":{{\"code\":\"AUDIT_CAPACITY_EXCEEDED\",\"message\":\"audit log has reached its configured limit\",\"retryable\":false,\"trace_id\":\"{d}\"}}}}",
            .{self.request_count},
        );
        return finishJson(507, body);
    }

    fn jsonResponse(self: *ControlServer, status: u16, text: []const u8) ControlError!Response {
        const body = try self.allocator.dupe(u8, text);
        return finishJson(status, body);
    }

    fn errorResponse(
        self: *ControlServer,
        code: ErrorCode,
        request: HttpRequest,
        message: []const u8,
        retryable: bool,
    ) ControlError!Response {
        _ = request;
        self.error_count += 1;
        try self.syncMetrics();
        const body = try std.fmt.allocPrint(
            self.allocator,
            "{{\"error\":{{\"code\":\"{s}\",\"message\":\"{s}\",\"retryable\":{},\"trace_id\":\"{d}\"}}}}",
            .{ code.label(), message, retryable, self.request_count },
        );
        return finishJson(statusFor(code), body);
    }
};

const whep_profile_link = "<urn:ietf:params:whep>; rel=\"profile\"";

fn applyWebRtcCors(request: HttpRequest, response: *Response) void {
    if (request.origin.len == 0) return;
    response.cors_origin = request.origin;
    response.vary_origin = true;
    response.cors_expose_headers = "Location, ETag, Link, Accept-Post, Allow";
    if (request.method == .OPTIONS) {
        response.cors_allow_methods = "OPTIONS, POST, GET, HEAD, PATCH, DELETE";
        response.cors_allow_headers = "Authorization, Content-Type, If-Match";
    }
}

fn strongEtag(
    allocator: std.mem.Allocator,
    resource_id: core.StableId,
) ControlError![]u8 {
    var buffer: [36]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    resource_id.format(&writer) catch return error.WriteFailed;
    return allocator.print("\"{s}\"", .{writer.buffered()});
}

fn ifMatchSatisfied(header: []const u8, expected_etag: []const u8) bool {
    var iterator = std.mem.splitScalar(u8, header, ',');
    while (iterator.next()) |part| {
        const candidate = std.mem.trim(u8, part, " \t");
        if (std.mem.eql(u8, candidate, "*") or
            std.mem.eql(u8, candidate, expected_etag))
        {
            return true;
        }
    }
    return false;
}

fn isTrickleContentType(content_type: []const u8) bool {
    var parameter_iterator = std.mem.splitScalar(u8, content_type, ';');
    while (parameter_iterator.next()) |parameter| {
        const media_type = std.mem.trim(u8, parameter, " \t");
        if (std.ascii.eqlIgnoreCase(
            media_type,
            "application/trickle-ice-sdpfrag",
        )) {
            return true;
        }
    }
    return false;
}

const ErrorCode = enum(u8) {
    unauthorized,
    forbidden,
    not_found,
    bad_request,
    unsupported_media_type,
    method_not_allowed,
    stream_not_found,
    session_not_found,
    conflict,
    capacity_exceeded,
    policy_denied,
    internal_error,
    precondition_failed,
    unprocessable_content,
    precondition_required,

    fn label(self: ErrorCode) []const u8 {
        return switch (self) {
            .unauthorized => "UNAUTHORIZED",
            .forbidden => "FORBIDDEN",
            .not_found => "NOT_FOUND",
            .bad_request => "INVALID_REQUEST",
            .unsupported_media_type => "UNSUPPORTED_MEDIA_TYPE",
            .method_not_allowed => "METHOD_NOT_ALLOWED",
            .stream_not_found => "STREAM_NOT_FOUND",
            .session_not_found => "SESSION_NOT_FOUND",
            .conflict => "CONFLICT",
            .capacity_exceeded => "CAPACITY_EXCEEDED",
            .policy_denied => "POLICY_DENIED",
            .internal_error => "INTERNAL_ERROR",
            .precondition_failed => "PRECONDITION_FAILED",
            .unprocessable_content => "UNPROCESSABLE_CONTENT",
            .precondition_required => "PRECONDITION_REQUIRED",
        };
    }
};

fn statusFor(code: ErrorCode) u16 {
    return switch (code) {
        .unauthorized => 401,
        .forbidden => 403,
        .not_found => 404,
        .bad_request => 400,
        .unsupported_media_type => 415,
        .method_not_allowed => 405,
        .stream_not_found => 404,
        .session_not_found => 404,
        .conflict => 409,
        .capacity_exceeded => 413,
        .policy_denied => 403,
        .internal_error => 500,
        .precondition_failed => 412,
        .unprocessable_content => 422,
        .precondition_required => 428,
    };
}

const PathSegments = struct {
    items: [8][]const u8,
    length: usize,

    fn get(self: *const PathSegments, index: usize) []const u8 {
        return self.items[index];
    }
};

fn splitPath(path: []const u8) PathSegments {
    var result: PathSegments = .{ .items = @splat(&.{}), .length = 0 };
    var iterator = std.mem.splitScalar(u8, path, '/');
    while (iterator.next()) |part| {
        if (part.len == 0) continue;
        if (result.length >= result.items.len) break;
        result.items[result.length] = part;
        result.length += 1;
    }
    return result;
}

fn metricsHistoryLimit(query: []const u8, available: usize) error{InvalidLimit}!usize {
    var requested: ?usize = null;
    var parameter_iterator = std.mem.splitScalar(u8, query, '&');
    while (parameter_iterator.next()) |parameter| {
        var pair = std.mem.splitScalar(u8, parameter, '=');
        const key = pair.next() orelse continue;
        const value = pair.next() orelse continue;
        if (!std.mem.eql(u8, key, "limit")) continue;
        const parsed = std.fmt.parseInt(usize, value, 10) catch return error.InvalidLimit;
        if (parsed == 0 or parsed > 4_096) return error.InvalidLimit;
        requested = parsed;
    }
    const limit = requested orelse available;
    return @min(limit, available);
}

fn finishJson(status: u16, body: []u8) Response {
    return .{ .status = status, .content_type = "application/json; charset=utf-8", .body = body };
}

fn isJson(content_type: []const u8) bool {
    var parameter_iterator = std.mem.splitScalar(u8, content_type, ';');
    while (parameter_iterator.next()) |parameter| {
        const media_type = std.mem.trim(u8, parameter, " \t");
        if (std.ascii.eqlIgnoreCase(media_type, "application/json")) return true;
    }
    return false;
}

fn isSdp(content_type: []const u8) bool {
    var parameter_iterator = std.mem.splitScalar(u8, content_type, ';');
    while (parameter_iterator.next()) |parameter| {
        const media_type = std.mem.trim(u8, parameter, " \t");
        if (std.ascii.eqlIgnoreCase(media_type, "application/sdp")) return true;
    }
    return false;
}

fn isOctetStream(content_type: []const u8) bool {
    var parameter_iterator = std.mem.splitScalar(u8, content_type, ';');
    while (parameter_iterator.next()) |parameter| {
        const media_type = std.mem.trim(u8, parameter, " \t");
        if (std.ascii.eqlIgnoreCase(media_type, "application/octet-stream")) {
            return true;
        }
    }
    return false;
}

fn nowNs() u64 {
    // Control API v0 uses a monotonic logical clock in the sans-I/O core.
    return 0;
}

fn writeId(json: *Stringify, id: core.StableId) Stringify.Error!void {
    var buffer: [36]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try id.format(&writer);
    try json.write(writer.buffered());
}

fn writeTrack(json: *Stringify, track: *const registry_mod.ControlTrack) Stringify.Error!void {
    try json.beginObject();
    try json.objectField("id");
    try json.write(track.id);
    try json.objectField("kind");
    try json.write(@tagName(track.kind));
    try json.objectField("codec");
    try json.write(@tagName(track.codec));
    try json.objectField("clock_rate");
    try json.write(track.clock_rate);
    try json.objectField("payload_format");
    try json.write(track.payload_format);
    try json.endObject();
}

fn writeStream(json: *Stringify, stream: *const registry_mod.StreamRecord) Stringify.Error!void {
    try json.beginObject();
    try json.objectField("id");
    try writeId(json, stream.id);
    try json.objectField("key");
    try json.beginObject();
    try json.objectField("tenant");
    try json.write(stream.key.tenant);
    try json.objectField("namespace");
    try json.write(stream.key.namespace);
    try json.objectField("stream_id");
    try json.write(stream.key.stream_id);
    try json.endObject();
    try json.objectField("state");
    try json.write(@tagName(stream.state));
    try json.objectField("created_ns");
    try json.write(stream.created_ns);
    try json.objectField("updated_ns");
    try json.write(stream.updated_ns);
    try json.objectField("tracks");
    try json.beginArray();
    for (stream.tracks.items) |*track| try writeTrack(json, track);
    try json.endArray();
    try json.endObject();
}

fn writeSession(json: *Stringify, session: *const registry_mod.SessionRecord) Stringify.Error!void {
    try json.beginObject();
    try json.objectField("id");
    try writeId(json, session.id);
    try json.objectField("stream_id");
    try writeId(json, session.stream_id);
    try json.objectField("role");
    try json.write(session.role.label());
    try json.objectField("protocol");
    try json.write(@tagName(session.protocol));
    try json.objectField("state");
    try json.write(session.state.label());
    try json.objectField("created_ns");
    try json.write(session.created_ns);
    try json.objectField("updated_ns");
    try json.write(session.updated_ns);
    try json.endObject();
}

const RouterMetricsSource = struct {
    packets: u64 = 7,

    fn refresh(
        context: *anyopaque,
        metrics: *observability.MetricRegistry,
    ) metrics_source.RefreshError!void {
        const self: *RouterMetricsSource = @ptrCast(@alignCast(context));
        try metrics.setCounter(
            "rivulet_router_test_packets_total",
            "Router protocol metrics test packets.",
            self.packets,
        );
    }
};

const RouterListenerMetrics = struct {
    cache_frames: usize = 12,

    fn refresh(
        context: *anyopaque,
        metrics: *observability.MetricRegistry,
    ) metrics_source.RefreshError!void {
        const self: *RouterListenerMetrics = @ptrCast(@alignCast(context));
        try metrics.setGauge(
            "rivulet_router_test_cache_frames",
            "Router listener cache metrics test frames.",
            @floatFromInt(self.cache_frames),
        );
        try metrics.setCounter(
            "rivulet_router_test_listener_packets_total",
            "Router listener metrics test packets.",
            @as(u64, @intCast(self.cache_frames)),
        );
    }
};

const RouterMetricClock = struct {
    now_ns: u64 = 100,

    fn read(context: *anyopaque) u64 {
        const self: *RouterMetricClock = @ptrCast(@alignCast(context));
        return self.now_ns;
    }

    fn source(self: *RouterMetricClock) observability.MetricHistoryClock {
        return .{
            .context = self,
            .now_ns = read,
        };
    }
};

const RouterTest = struct {
    allocator: std.mem.Allocator,
    config: config_mod.Config,
    prng: std.Random.DefaultPrng,
    events: observability.EventBus,
    metrics: observability.MetricRegistry,
    audit: observability.AuditLog,
    registry: registry_mod.Registry,
    server: ControlServer,

    fn init(allocator: std.mem.Allocator) (std.mem.Allocator.Error || error{InvalidConfig})!*RouterTest {
        const config = try config_mod.parse(allocator, config_mod.example_json);
        errdefer @constCast(&config).deinit();
        const self = try allocator.create(RouterTest);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .config = config,
            .prng = std.Random.DefaultPrng.init(2026),
            .events = undefined,
            .metrics = undefined,
            .audit = undefined,
            .registry = undefined,
            .server = undefined,
        };
        self.events = observability.EventBus.init(allocator, 64, self.prng.random());
        self.metrics = observability.MetricRegistry.init(allocator);
        self.audit = observability.AuditLog.init(allocator, self.config.audit.max_records);
        self.registry = registry_mod.Registry.init(allocator, self.config.limits.max_streams, self.config.limits.max_sessions_per_stream, self.config.limits.max_tracks_per_stream, self.prng.random(), &self.events);
        self.server = ControlServer.init(allocator, &self.config, &self.registry, &self.events, &self.metrics);
        self.server.audit = &self.audit;
        return self;
    }

    fn deinit(self: *RouterTest) void {
        self.registry.deinit();
        self.metrics.deinit();
        self.audit.deinit();
        self.events.deinit();
        self.config.deinit();
        self.allocator.destroy(self);
    }

    fn request(self: *RouterTest, method: http.HttpMethod, target: []const u8, body: []const u8) ControlError!Response {
        return self.requestWithContentType(
            method,
            target,
            body,
            if (body.len != 0) "application/json" else "",
        );
    }

    fn requestWithContentType(
        self: *RouterTest,
        method: http.HttpMethod,
        target: []const u8,
        body: []const u8,
        content_type: []const u8,
    ) ControlError!Response {
        return self.requestWithHeaders(
            method,
            target,
            body,
            content_type,
            "",
            "",
        );
    }

    fn requestWithHeaders(
        self: *RouterTest,
        method: http.HttpMethod,
        target: []const u8,
        body: []const u8,
        content_type: []const u8,
        origin: []const u8,
        if_match: []const u8,
    ) ControlError!Response {
        return self.server.handle(.{
            .method = method,
            .target = target,
            .version = "HTTP/1.1",
            .body = body,
            .authorization = "Bearer change-this-local-token",
            .content_type = content_type,
            .origin = origin,
            .if_match = if_match,
        });
    }

    fn preflightRequest(
        self: *RouterTest,
        method: http.HttpMethod,
        target: []const u8,
        origin: []const u8,
    ) ControlError!Response {
        return self.server.handle(.{
            .method = method,
            .target = target,
            .version = "HTTP/1.1",
            .body = "",
            .authorization = "",
            .content_type = "",
            .origin = origin,
            .access_control_request_method = "POST",
            .access_control_request_headers = "authorization, content-type",
        });
    }

    fn unauthorizedRequest(self: *RouterTest, target: []const u8) ControlError!Response {
        return self.server.handle(.{
            .method = .GET,
            .target = target,
            .version = "HTTP/1.1",
            .body = "",
            .authorization = "Bearer wrong-token",
            .content_type = "",
        });
    }
};

const create_body =
    \\{
    \\  "tenant":"tenant",
    \\  "namespace":"live",
    \\  "stream_id":"camera",
    \\  "tracks":[{"id":"v0","kind":"video","codec":"h264","clock_rate":90000,"payload_format":"control-h264"}]
    \\}
;

fn jsonValue(allocator: std.mem.Allocator, body: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, body, .{});
}

const WebRtcRouteHandler = struct {
    registry: *registry_mod.Registry,
    pipeline: *media.Pipeline,
    tracks: []const media.Track,
    bindings: []const crypto.webrtc_rtp.Binding,
    fingerprint: rivulet_sdp.Fingerprint,
    keying_material: [56]u8,
    random: std.Random.DefaultPrng,
    created: usize = 0,

    fn interface(self: *WebRtcRouteHandler) webrtc_http_signaling.OfferHandler {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn create(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        stream_id: core.StableId,
        role: crypto.webrtc_signaling.SignalingRole,
        offer_sdp: []const u8,
        now_ns: u64,
    ) webrtc_http_signaling.Error!webrtc_http_signaling.OfferedSession {
        const self: *WebRtcRouteHandler = @ptrCast(@alignCast(context));
        const session = try allocator.create(webrtc_session.WebRtcRegistrySession);
        errdefer allocator.destroy(session);
        session.* = try webrtc_session.WebRtcRegistrySession.init(
            allocator,
            self.random.random(),
            self.registry,
            .{
                .stream_id = stream_id,
                .media = .{
                    .role = role,
                    .signaling = .{
                        .local_ice_ufrag = "localufrag",
                        .local_ice_password = "localicepassword",
                        .local_fingerprint = self.fingerprint,
                        .codec_preference = .{
                            .codec = "h264",
                            .kind = .video,
                        },
                        .session_name = "Rivulet WHIP/WHEP",
                    },
                    .ice = .{
                        .local_ufrag = "localufrag",
                        .local_password = "localicepassword",
                    },
                    .security = .{
                        .profile = .aes_128_gcm,
                        .dtls_role = .server,
                        .exported_keying_material = &self.keying_material,
                        .remote_fingerprint = self.fingerprint,
                    },
                    .producer = self.pipeline,
                    .tracks = self.tracks,
                    .bindings = self.bindings,
                },
            },
        );
        errdefer session.deinit();
        const answer = try session.handleOffer(allocator, offer_sdp, now_ns);
        self.created += 1;
        return .{ .session = session, .answer = answer.answer };
    }
};

const RejectWebRtcFactory = struct {
    calls: usize = 0,

    fn interface(self: *RejectWebRtcFactory) webrtc_udp_listener.SessionFactory {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn create(
        context: *anyopaque,
        _: std.mem.Allocator,
        _: net.Address,
        _: u64,
    ) webrtc_udp_listener.SessionFactoryError!*webrtc_session.WebRtcRegistrySession {
        const self: *RejectWebRtcFactory = @ptrCast(@alignCast(context));
        self.calls += 1;
        return error.InvalidArgument;
    }
};

fn buildWebRtcRouteOffer(
    allocator: std.mem.Allocator,
    fingerprint: rivulet_sdp.Fingerprint,
) ![]u8 {
    const fingerprint_text = try fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);
    return allocator.print(
        "v=0\r\n" ++
            "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
            "s=WebRTC\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:remoteufrag\r\n" ++
            "a=ice-pwd:remoteicepassword\r\n" ++
            "a=fingerprint:sha-256 {s}\r\n" ++
            "a=setup:actpass\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:0\r\n" ++
            "a=sendrecv\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:96 H264/90000\r\n",
        .{fingerprint_text},
    );
}

fn buildWebRtcPartialOffer(
    allocator: std.mem.Allocator,
    fingerprint: rivulet_sdp.Fingerprint,
) ![]u8 {
    const fingerprint_text = try fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);
    return allocator.print(
        "v=0\r\n" ++
            "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
            "s=WebRTC Partial\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-options:trickle\r\n" ++
            "a=ice-ufrag:remoteufrag\r\n" ++
            "a=ice-pwd:remoteicepassword\r\n" ++
            "a=fingerprint:sha-256 {s}\r\n" ++
            "a=setup:actpass\r\n" ++
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:audio-0\r\n" ++
            "a=sendonly\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:111 opus/48000/2\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:video-0\r\n" ++
            "a=sendonly\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:96 H264/90000\r\n",
        .{fingerprint_text},
    );
}

test "control API exposes WHIP and WHEP HTTP signaling resources" {
    const allocator = std.testing.allocator;
    var test_state = try RouterTest.init(allocator);
    defer test_state.deinit();
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };
    var fingerprint_bytes: [32]u8 = undefined;
    for (&fingerprint_bytes, 0..) |*byte, index| {
        byte.* = @intCast(index);
    }
    const fingerprint = rivulet_sdp.Fingerprint{
        .bytes = fingerprint_bytes,
    };
    var handler = WebRtcRouteHandler{
        .registry = &test_state.registry,
        .pipeline = &pipeline,
        .tracks = &tracks,
        .bindings = &bindings,
        .fingerprint = fingerprint,
        .keying_material = @splat(0x11),
        .random = std.Random.DefaultPrng.init(9001),
    };
    var reject_factory = RejectWebRtcFactory{};
    const listener_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    var listener = try webrtc_udp_listener.WebRtcUdpListener.init(
        allocator,
        io,
        listener_socket,
        reject_factory.interface(),
        .{ .maximum_sessions = 4 },
    );
    defer listener.deinit();
    var signaling = webrtc_http_signaling.WebRtcHttpSignaling.init(
        &listener,
        handler.interface(),
    );
    test_state.server.setWebRtcSignaling(&signaling);

    var created = try test_state.request(.POST, "/v0/streams", create_body);
    defer created.deinit(allocator);
    var parsed_created = try jsonValue(allocator, created.body);
    defer parsed_created.deinit();
    const stream_id = parsed_created.value.object.get("id").?.string;
    const offer = try buildWebRtcRouteOffer(allocator, fingerprint);
    defer allocator.free(offer);
    const partial_offer = try buildWebRtcPartialOffer(allocator, fingerprint);
    defer allocator.free(partial_offer);
    const origin = "https://studio.example";
    const trickle_fragment = "a=group:BUNDLE video-0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=candidate:1 1 udp 2122260223 192.0.2.10 50000 typ host " ++
        "generation 0\r\n" ++
        "a=end-of-candidates\r\n";
    const restart_fragment = "a=group:BUNDLE video-0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=ice-ufrag:newufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=end-of-candidates\r\n";

    var whip_path_buffer: [96]u8 = undefined;
    const whip_path = try std.fmt.bufPrint(
        &whip_path_buffer,
        "/v0/whip/{s}",
        .{stream_id},
    );
    var preflight = try test_state.preflightRequest(.OPTIONS, whip_path, origin);
    defer preflight.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), preflight.status);
    try std.testing.expectEqualStrings(
        "application/sdp",
        preflight.accept_post.?,
    );
    try std.testing.expectEqualStrings(
        "OPTIONS, POST, GET, HEAD",
        preflight.allow.?,
    );
    try std.testing.expectEqualStrings(origin, preflight.cors_origin.?);
    try std.testing.expectEqualStrings(
        "OPTIONS, POST, GET, HEAD, PATCH, DELETE",
        preflight.cors_allow_methods.?,
    );
    try std.testing.expectEqualStrings(
        "Authorization, Content-Type, If-Match",
        preflight.cors_allow_headers.?,
    );
    try std.testing.expect(preflight.vary_origin);

    var get_endpoint = try test_state.request(.GET, whip_path, "");
    defer get_endpoint.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), get_endpoint.status);
    try std.testing.expectEqual(@as(usize, 0), get_endpoint.body.len);
    try std.testing.expectEqual(@as(usize, 0), get_endpoint.content_type.len);
    var get_cors = try test_state.requestWithHeaders(
        .GET,
        whip_path,
        "",
        "",
        origin,
        "",
    );
    defer get_cors.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), get_cors.status);
    try std.testing.expectEqualStrings(origin, get_cors.cors_origin.?);
    try std.testing.expect(get_cors.cors_expose_headers != null);
    try std.testing.expect(get_cors.vary_origin);

    var wrong_type = try test_state.requestWithContentType(
        .POST,
        whip_path,
        offer,
        "application/json",
    );
    defer wrong_type.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 415), wrong_type.status);
    var invalid_offer = try test_state.requestWithContentType(
        .POST,
        whip_path,
        "v=0\r\n",
        "application/sdp",
    );
    defer invalid_offer.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), invalid_offer.status);

    var whip = try test_state.requestWithContentType(
        .POST,
        whip_path,
        partial_offer,
        "application/sdp",
    );
    defer whip.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 201), whip.status);
    try std.testing.expectEqualStrings("application/sdp", whip.content_type);
    try std.testing.expect(std.mem.indexOf(
        u8,
        whip.body,
        "a=group:BUNDLE video-0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, whip.body, "a=ice-lite\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        whip.body,
        "a=ice-options:trickle\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        whip.body,
        "m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n",
    ) != null);
    const rejected_audio = std.mem.indexOf(
        u8,
        whip.body,
        "m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n",
    ).?;
    const accepted_video = std.mem.indexOf(
        u8,
        whip.body,
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n",
    ).?;
    try std.testing.expect(rejected_audio < accepted_video);
    try std.testing.expect(std.mem.indexOf(u8, whip.body, "a=recvonly\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, whip.body, "a=rtpmap:111") == null);
    try std.testing.expect(whip.etag != null);
    try std.testing.expectEqual(@as(usize, 38), whip.etag.?.len);
    try std.testing.expect(whip.etag.?[0] == '"');
    try std.testing.expect(whip.etag.?[37] == '"');
    const whip_location = try allocator.dupe(
        u8,
        whip.location orelse return error.TestExpectedLocation,
    );
    defer allocator.free(whip_location);
    const whip_etag = try allocator.dupe(
        u8,
        whip.etag orelse return error.TestExpectedEtag,
    );
    defer allocator.free(whip_etag);
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), test_state.registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), handler.created);

    var whip_get = try test_state.request(.GET, whip_location, "");
    defer whip_get.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whip_get.status);
    try std.testing.expectEqual(@as(usize, 0), whip_get.body.len);
    var whip_head = try test_state.request(.HEAD, whip_location, "");
    defer whip_head.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whip_head.status);
    try std.testing.expectEqual(@as(usize, 0), whip_head.body.len);
    var session_preflight = try test_state.preflightRequest(
        .OPTIONS,
        whip_location,
        origin,
    );
    defer session_preflight.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), session_preflight.status);
    try std.testing.expectEqualStrings(
        "OPTIONS, GET, HEAD, PATCH, DELETE",
        session_preflight.allow.?,
    );

    var wrong_patch_type = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        trickle_fragment,
        "application/sdp",
        "",
        whip_etag,
    );
    defer wrong_patch_type.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 415), wrong_patch_type.status);
    var missing_if_match = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        trickle_fragment,
        "application/trickle-ice-sdpfrag",
        origin,
        "",
    );
    defer missing_if_match.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 428), missing_if_match.status);
    try std.testing.expectEqualStrings(origin, missing_if_match.cors_origin.?);
    var stale_if_match = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        trickle_fragment,
        "application/trickle-ice-sdpfrag",
        "",
        "\"stale\"",
    );
    defer stale_if_match.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 412), stale_if_match.status);
    var malformed_patch = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        "a=group:BUNDLE video-0\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "a=mid:video-0\r\n" ++
            "a=candidate:broken\r\n",
        "application/trickle-ice-sdpfrag",
        "",
        whip_etag,
    );
    defer malformed_patch.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), malformed_patch.status);
    var restart_patch = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        restart_fragment,
        "application/trickle-ice-sdpfrag",
        "",
        whip_etag,
    );
    defer restart_patch.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 422), restart_patch.status);
    var trickle_patch = try test_state.requestWithHeaders(
        .PATCH,
        whip_location,
        trickle_fragment,
        "application/trickle-ice-sdpfrag",
        origin,
        whip_etag,
    );
    defer trickle_patch.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 204), trickle_patch.status);
    try std.testing.expectEqual(@as(usize, 0), trickle_patch.body.len);
    try std.testing.expect(trickle_patch.etag == null);
    try std.testing.expectEqualStrings(origin, trickle_patch.cors_origin.?);

    var closed = try test_state.requestWithHeaders(
        .DELETE,
        whip_location,
        "",
        "",
        "",
        "\"ignored-on-delete\"",
    );
    defer closed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), closed.status);
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), test_state.registry.sessionCount());
    var closed_again = try test_state.request(.DELETE, whip_location, "");
    defer closed_again.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 404), closed_again.status);

    var whep_path_buffer: [96]u8 = undefined;
    const whep_path = try std.fmt.bufPrint(
        &whep_path_buffer,
        "/v0/whep/{s}",
        .{stream_id},
    );
    var whep_preflight = try test_state.preflightRequest(
        .OPTIONS,
        whep_path,
        origin,
    );
    defer whep_preflight.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whep_preflight.status);
    try std.testing.expectEqualStrings(
        whep_profile_link,
        whep_preflight.link.?,
    );
    var whep_endpoint_head = try test_state.request(.HEAD, whep_path, "");
    defer whep_endpoint_head.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whep_endpoint_head.status);
    try std.testing.expectEqualStrings(
        "application/sdp",
        whep_endpoint_head.content_type,
    );
    try std.testing.expectEqualStrings(
        whep_profile_link,
        whep_endpoint_head.link.?,
    );
    try std.testing.expectEqual(@as(usize, 0), whep_endpoint_head.body.len);
    var whep = try test_state.requestWithContentType(
        .POST,
        whep_path,
        offer,
        "application/sdp",
    );
    defer whep.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 201), whep.status);
    try std.testing.expect(std.mem.indexOf(u8, whep.body, "a=sendonly\r\n") != null);
    const whep_location = try allocator.dupe(
        u8,
        whep.location orelse return error.TestExpectedLocation,
    );
    defer allocator.free(whep_location);
    const whep_etag = try allocator.dupe(
        u8,
        whep.etag orelse return error.TestExpectedEtag,
    );
    defer allocator.free(whep_etag);
    var whep_session_head = try test_state.request(.HEAD, whep_location, "");
    defer whep_session_head.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whep_session_head.status);
    try std.testing.expectEqualStrings(
        "application/sdp",
        whep_session_head.content_type,
    );
    try std.testing.expectEqualStrings(
        whep_profile_link,
        whep_session_head.link.?,
    );
    var whep_counteroffer_patch = try test_state.requestWithHeaders(
        .PATCH,
        whep_location,
        "v=0\r\n",
        "application/sdp",
        "",
        whep_etag,
    );
    defer whep_counteroffer_patch.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 422), whep_counteroffer_patch.status);
    const whep_fragment = "a=group:BUNDLE 0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "a=mid:0\r\n" ++
        "a=candidate:2 1 udp 2122260223 192.0.2.11 50000 typ host " ++
        "generation 0\r\n" ++
        "a=end-of-candidates\r\n";
    var whep_trickle = try test_state.requestWithHeaders(
        .PATCH,
        whep_location,
        whep_fragment,
        "application/trickle-ice-sdpfrag",
        "",
        whep_etag,
    );
    defer whep_trickle.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 204), whep_trickle.status);
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    var whep_closed = try test_state.request(.DELETE, whep_location, "");
    defer whep_closed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), whep_closed.status);
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), test_state.registry.sessionCount());

    var disabled_state = try RouterTest.init(allocator);
    defer disabled_state.deinit();
    var disabled = try disabled_state.requestWithContentType(
        .POST,
        "/v0/whip/00000000-0000-0000-0000-000000000000",
        offer,
        "application/sdp",
    );
    defer disabled.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 404), disabled.status);
}

test "control API creates, reads, patches and deletes a stream" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();

    var create = try test_state.request(.POST, "/v0/streams", create_body);
    defer create.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 201), create.status);
    try std.testing.expectEqualStrings("application/json; charset=utf-8", create.content_type);
    try std.testing.expect(std.mem.indexOf(u8, create.body, "\"state\":\"created\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, create.body, "\"clock_rate\":90000") != null);

    var parsed_create = try jsonValue(std.testing.allocator, create.body);
    defer parsed_create.deinit();
    const id_text = parsed_create.value.object.get("id").?.string;

    var id_path_buffer: [64]u8 = undefined;
    const id_path = try std.fmt.bufPrint(&id_path_buffer, "/v0/streams/{s}", .{id_text});
    var fetched = try test_state.request(.GET, id_path, "");
    defer fetched.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), fetched.status);
    try std.testing.expect(std.mem.indexOf(u8, fetched.body, "\"stream_id\":\"camera\"") != null);

    var tracks_path_buffer: [80]u8 = undefined;
    const tracks_path = try std.fmt.bufPrint(&tracks_path_buffer, "/v0/streams/{s}/tracks", .{id_text});
    var tracks = try test_state.request(.GET, tracks_path, "");
    defer tracks.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.indexOf(u8, tracks.body, "\"id\":\"v0\"") != null);

    var patch = try test_state.request(.PATCH, id_path, "{\"state\":\"live\"}");
    defer patch.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), patch.status);
    try std.testing.expect(std.mem.indexOf(u8, patch.body, "\"state\":\"live\"") != null);

    var deleted = try test_state.request(.DELETE, id_path, "");
    defer deleted.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), deleted.status);
    try std.testing.expectEqual(@as(usize, 0), test_state.registry.streamCount());

    var fetched_after_delete = try test_state.request(.GET, id_path, "");
    defer fetched_after_delete.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 404), fetched_after_delete.status);
    try std.testing.expect(std.mem.indexOf(u8, fetched_after_delete.body, "STREAM_NOT_FOUND") != null);
}

test "control API authorizes routes and exposes ordered events" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();

    var denied = try test_state.unauthorizedRequest("/v0/streams");
    defer denied.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 401), denied.status);
    try std.testing.expect(std.mem.indexOf(u8, denied.body, "UNAUTHORIZED") != null);

    var health = try test_state.server.handle(.{
        .method = .GET,
        .target = "/v0/health",
        .version = "HTTP/1.1",
        .body = "",
    });
    defer health.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), health.status);
    try std.testing.expect(std.mem.indexOf(u8, health.body, "\"status\":\"ok\"") != null);

    var created = try test_state.request(.POST, "/v0/streams", create_body);
    defer created.deinit(std.testing.allocator);
    var parsed_created = try jsonValue(std.testing.allocator, created.body);
    defer parsed_created.deinit();
    const created_id = parsed_created.value.object.get("id").?.string;
    var patch_path_buffer: [64]u8 = undefined;
    const patch_path = try std.fmt.bufPrint(&patch_path_buffer, "/v0/streams/{s}", .{created_id});
    var patched = try test_state.request(.PATCH, patch_path, "{\"state\":\"ready\"}");
    defer patched.deinit(std.testing.allocator);
    var events = try test_state.request(.GET, "/v0/events?cursor=0", "");
    defer events.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), events.status);
    try std.testing.expect(std.mem.indexOf(u8, events.body, "rivulet.stream.created") != null);
    try std.testing.expect(std.mem.indexOf(u8, events.body, "rivulet.stream.ready") != null);
    const created_index = std.mem.indexOf(u8, events.body, "rivulet.stream.created").?;
    const ready_index = std.mem.indexOf(u8, events.body, "rivulet.stream.ready").?;
    try std.testing.expect(created_index < ready_index);
}

test "consumer sessions and Prometheus metrics remain consistent" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();

    var created = try test_state.request(.POST, "/v0/streams", create_body);
    defer created.deinit(std.testing.allocator);
    var parsed = try jsonValue(std.testing.allocator, created.body);
    defer parsed.deinit();
    const id_text = parsed.value.object.get("id").?.string;

    var consumers_buffer: [96]u8 = undefined;
    const consumers_path = try std.fmt.bufPrint(&consumers_buffer, "/v0/streams/{s}/consumers", .{id_text});
    var session = try test_state.request(.POST, consumers_path, "");
    defer session.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 201), session.status);
    try std.testing.expect(std.mem.indexOf(u8, session.body, "\"role\":\"consumer\"") != null);
    try std.testing.expectEqual(@as(usize, 1), test_state.registry.sessionCount());

    var metrics = try test_state.request(.GET, "/v0/metrics", "");
    defer metrics.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), metrics.status);
    try std.testing.expect(std.mem.indexOf(u8, metrics.body, "rivulet_streams 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics.body, "rivulet_sessions 1\n") != null);

    var parsed_session = try jsonValue(std.testing.allocator, session.body);
    defer parsed_session.deinit();
    var sessions_buffer: [96]u8 = undefined;
    const session_path = try std.fmt.bufPrint(&sessions_buffer, "/v0/sessions/{s}", .{parsed_session.value.object.get("id").?.string});
    var closed = try test_state.request(.DELETE, session_path, "");
    defer closed.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), closed.status);

    var metrics_after = try test_state.request(.GET, "/v0/metrics", "");
    defer metrics_after.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.indexOf(u8, metrics_after.body, "rivulet_sessions 0\n") != null);
}

test "metrics endpoint refreshes registered protocol sources" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();
    var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(
        std.testing.allocator,
        1,
    );
    defer protocol_metrics.deinit();
    var source_context: RouterMetricsSource = .{};
    const session_id = core.StableId{ .high = 7, .low = 11 };
    try protocol_metrics.register(.{
        .session_id = session_id,
        .context = &source_context,
        .refresh = RouterMetricsSource.refresh,
    });
    test_state.server.setProtocolMetrics(&protocol_metrics);

    var first = try test_state.request(.GET, "/v0/metrics", "");
    defer first.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), first.status);
    try std.testing.expect(
        std.mem.indexOf(u8, first.body, "rivulet_router_test_packets_total 7\n") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, first.body, "rivulet_protocol_metric_sources 1\n") != null,
    );

    source_context.packets = 9;
    var second = try test_state.request(.GET, "/v0/metrics", "");
    defer second.deinit(std.testing.allocator);
    try std.testing.expect(
        std.mem.indexOf(u8, second.body, "rivulet_router_test_packets_total 9\n") != null,
    );

    try std.testing.expect(protocol_metrics.unregister(session_id));
    var third = try test_state.request(.GET, "/v0/metrics", "");
    defer third.deinit(std.testing.allocator);
    try std.testing.expect(
        std.mem.indexOf(u8, third.body, "rivulet_protocol_metric_sources 0\n") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, third.body, "rivulet_router_test_packets_total") == null,
    );
}

test "metrics endpoint refreshes listener metrics" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();
    var listener_metrics: RouterListenerMetrics = .{};
    test_state.server.setListenerMetrics(
        &listener_metrics,
        RouterListenerMetrics.refresh,
    );

    var first = try test_state.request(.GET, "/v0/metrics", "");
    defer first.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), first.status);
    try std.testing.expect(
        std.mem.indexOf(u8, first.body, "rivulet_router_test_cache_frames 12\n") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, first.body, "rivulet_router_test_listener_packets_total 12\n") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, first.body, "rivulet_listener_metric_sources 1\n") != null,
    );

    listener_metrics.cache_frames = 18;
    var second = try test_state.request(.GET, "/v0/metrics", "");
    defer second.deinit(std.testing.allocator);
    try std.testing.expect(
        std.mem.indexOf(u8, second.body, "rivulet_router_test_cache_frames 18\n") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, second.body, "rivulet_router_test_listener_packets_total 18\n") != null,
    );
}

test "metrics scrapes capture bounded history and support query/export" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();
    var history = try observability.MetricHistory.init(std.testing.allocator, .{
        .maximum_snapshots = 2,
    });
    defer history.deinit();
    var clock: RouterMetricClock = .{ .now_ns = 100 };
    test_state.server.setMetricsHistory(&history, clock.source());

    var first = try test_state.request(.GET, "/v0/metrics", "");
    defer first.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), history.count());
    try std.testing.expectEqual(@as(u64, 100), history.latest().?.captured_at_ns);

    clock.now_ns = 200;
    var second = try test_state.request(.GET, "/v0/metrics", "");
    defer second.deinit(std.testing.allocator);
    clock.now_ns = 300;
    var third = try test_state.request(.GET, "/v0/metrics", "");
    defer third.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), history.count());
    try std.testing.expectEqual(@as(u64, 2), history.snapshots.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 3), history.snapshots.items[1].sequence);
    try std.testing.expect(
        std.mem.indexOf(u8, third.body, "rivulet_metric_history_snapshots 2\n") != null,
    );

    var listed = try test_state.request(.GET, "/v0/metrics/history?limit=1", "");
    defer listed.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), listed.status);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"count\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"sequence\":3") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"captured_at_ns\":300") != null);

    var invalid = try test_state.request(.GET, "/v0/metrics/history?limit=0", "");
    defer invalid.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 400), invalid.status);

    var exported = try test_state.request(.GET, "/v0/metrics/history/export", "");
    defer exported.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), exported.status);
    try std.testing.expectEqualStrings("application/octet-stream", exported.content_type);
    try std.testing.expect(std.mem.startsWith(u8, exported.body, "RVMH"));
    var decoded = try observability.MetricHistory.decodeAll(
        std.testing.allocator,
        exported.body,
        .{ .maximum_snapshots = 2 },
    );
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 2), decoded.count());

    var imported = try test_state.requestWithContentType(
        .POST,
        "/v0/metrics/history/import",
        exported.body,
        "application/octet-stream",
    );
    defer imported.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), imported.status);
    try std.testing.expect(
        std.mem.indexOf(u8, imported.body, "\"snapshots\":2") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, imported.body, "\"last_sequence\":3") != null,
    );

    var wrong_type = try test_state.requestWithContentType(
        .POST,
        "/v0/metrics/history/import",
        exported.body,
        "application/json",
    );
    defer wrong_type.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 415), wrong_type.status);

    var corrupt = try test_state.requestWithContentType(
        .POST,
        "/v0/metrics/history/import",
        "corrupt",
        "application/octet-stream",
    );
    defer corrupt.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 400), corrupt.status);
    try std.testing.expectEqual(@as(usize, 2), history.count());
}

test "control API exposes machine-readable contracts" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();

    var schema = try test_state.request(.GET, "/v0/config.schema.json", "");
    defer schema.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), schema.status);
    var parsed_schema = try jsonValue(std.testing.allocator, schema.body);
    defer parsed_schema.deinit();
    try std.testing.expect(parsed_schema.value == .object);

    var openapi = try test_state.request(.GET, "/v0/openapi.json", "");
    defer openapi.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), openapi.status);
    var parsed_openapi = try jsonValue(std.testing.allocator, openapi.body);
    defer parsed_openapi.deinit();
    const paths = parsed_openapi.value.object.get("paths").?.object;
    try std.testing.expect(paths.get("/v0/streams") != null);
    try std.testing.expect(paths.get("/v0/sessions/{session_id}") != null);
    try std.testing.expect(paths.get("/v0/events") != null);
}

test "control API records structured audit events and exposes shutdown policy" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();
    @constCast(&test_state.config).control.allow_shutdown = true;

    var unauthorized = try test_state.unauthorizedRequest("/v0/streams");
    defer unauthorized.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 401), unauthorized.status);

    var created = try test_state.request(.POST, "/v0/streams", create_body);
    defer created.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 201), created.status);

    var audit = try test_state.request(.GET, "/v0/audit", "");
    defer audit.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), audit.status);
    try std.testing.expect(std.mem.indexOf(u8, audit.body, "authorization_failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit.body, "stream_create") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit.body, "\"cursor\":2") != null);

    var shutdown = try test_state.request(.POST, "/v0/shutdown", "");
    defer shutdown.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 202), shutdown.status);
    try std.testing.expect(test_state.server.isShutdownRequested());
    var audit_after = try test_state.request(.GET, "/v0/audit", "");
    defer audit_after.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.indexOf(u8, audit_after.body, "shutdown_request") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_after.body, "\"cursor\":3") != null);
}

test "shutdown endpoint defaults to disabled policy" {
    var test_state = try RouterTest.init(std.testing.allocator);
    defer test_state.deinit();
    var denied = try test_state.request(.POST, "/v0/shutdown", "");
    defer denied.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 403), denied.status);
    try std.testing.expect(!test_state.server.isShutdownRequested());
    try std.testing.expect(std.mem.indexOf(u8, denied.body, "POLICY_DENIED") != null);
}
