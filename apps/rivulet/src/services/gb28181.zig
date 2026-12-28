const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_server = @import("rivulet-server");
const rivulet_observability = @import("rivulet-observability");

pub const Gb28181Runtime = struct {
    allocator: std.mem.Allocator,
    signaling: rivulet_server.Gb28181Signaling,

    pub fn init(
        self: *Gb28181Runtime,
        allocator: std.mem.Allocator,
        config: rivulet_config.Gb28181Config,
        sip_domain: []const u8,
    ) !void {
        const keepalive_timeout_us = std.math.mul(
            u64,
            config.keepalive_timeout_seconds,
            std.time.us_per_s,
        ) catch return error.InvalidGb28181Config;
        const signaling = try rivulet_server.Gb28181Signaling.init(
            allocator,
            .{
                .platform_id = config.platform_id,
                .domain = sip_domain,
                .keepalive_timeout_us = keepalive_timeout_us,
                .maximum_devices = config.maximum_devices,
                .maximum_catalog_items_per_device = config.maximum_catalog_items_per_device,
                .maximum_field_bytes = config.maximum_field_bytes,
            },
        );
        self.* = .{ .allocator = allocator, .signaling = signaling };
    }

    pub fn deinit(self: *Gb28181Runtime) void {
        self.signaling.deinit();
        self.* = undefined;
    }

    pub fn messageHandler(self: *Gb28181Runtime) rivulet_server.SipMessageHandler {
        return .{
            .context = &self.signaling,
            .handle = handleSipMessage,
        };
    }

    fn handleSipMessage(
        context: *anyopaque,
        message: *const rivulet_server.SipMessageContext,
    ) rivulet_server.SipMessageDecision {
        const signaling: *rivulet_server.Gb28181Signaling =
            @ptrCast(@alignCast(context));
        return signaling.handleSipMessage(message);
    }

    pub fn pollQueries(
        self: *Gb28181Runtime,
        sip: *rivulet_server.SipServer,
        now_us: u64,
    ) !void {
        var attempts: usize = 0;
        while (attempts < 4) : (attempts += 1) {
            const query = self.signaling.pendingQuery(now_us) orelse break;
            const body = switch (query.kind) {
                .catalog => try rivulet_server.buildGb28181CatalogQuery(
                    self.allocator,
                    &query.device_id,
                    query.sn,
                ),
                .device_info => try rivulet_server.buildGb28181DeviceInfoQuery(
                    self.allocator,
                    &query.device_id,
                    query.sn,
                ),
            };
            defer self.allocator.free(body);
            const result = try sip.sendMessageToRegistered(
                self.signaling.platformId(),
                &query.device_id,
                "Application/MANSCDP+xml",
                body,
                now_us,
            );
            if (result != .queued) break;
            self.signaling.markQuerySent(query, now_us);
        }
    }
};

pub fn publishGb28181Metrics(
    runtime: *Gb28181Runtime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const stats = runtime.signaling.stats();
    metrics.setGauge(
        "rivulet_gb28181_devices",
        "Tracked GB28181 devices.",
        @floatFromInt(stats.devices),
    ) catch {};
    metrics.setGauge(
        "rivulet_gb28181_online_devices",
        "Online GB28181 devices.",
        @floatFromInt(stats.online_devices),
    ) catch {};
    metrics.setGauge(
        "rivulet_gb28181_catalog_items",
        "Stored GB28181 catalog items.",
        @floatFromInt(stats.catalog_items),
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_keepalives_total",
        "Accepted GB28181 Keepalive notifications.",
        stats.keepalives_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_catalog_responses_total",
        "Accepted GB28181 Catalog responses.",
        stats.catalog_responses_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_device_info_responses_total",
        "Accepted GB28181 DeviceInfo responses.",
        stats.device_info_responses_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_catalog_queries_sent_total",
        "GB28181 Catalog queries sent.",
        stats.catalog_queries_sent,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_device_info_queries_sent_total",
        "GB28181 DeviceInfo queries sent.",
        stats.device_info_queries_sent,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_rejected_messages_total",
        "Rejected GB28181 MESSAGE requests.",
        stats.rejected_messages,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_offline_transitions_total",
        "GB28181 device keepalive timeout transitions.",
        stats.offline_transitions,
    ) catch {};
}
