const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_server = @import("rivulet-server");
const rivulet_observability = @import("rivulet-observability");

pub const OnvifRuntime = struct {
    server: rivulet_server.OnvifServer,

    pub fn init(
        self: *OnvifRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.OnvifConfig,
    ) !void {
        const http_listen = rivulet_net.Address.parseLiteral(
            config.http_listen,
        ) catch return error.InvalidOnvifConfig;
        const discovery_listen: ?rivulet_net.Address =
            if (!config.discovery_enabled or
            config.discovery_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(
                    config.discovery_listen,
                ) catch return error.InvalidOnvifConfig;
        const discovery_group: ?rivulet_net.Address =
            if (!config.discovery_enabled or
            config.discovery_group.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(
                    config.discovery_group,
                ) catch return error.InvalidOnvifConfig;
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 =
            undefined;
        try io.randomSecure(&seed);
        defer std.crypto.secureZero(u8, &seed);
        const server = try rivulet_server.OnvifServer.init(
            allocator,
            io,
            .{
                .service = .{
                    .advertised_host = config.advertised_host,
                    .http_port = 0,
                    .device_uuid = config.device_uuid,
                    .device_name = config.device_name,
                    .manufacturer = "Rivulet",
                    .model = "Rivulet Media Server",
                    .firmware_version = "0.1.0",
                    .serial_number = "rivulet-0001",
                    .hardware_id = "rivulet",
                    .location = "local",
                    .stream_uri = config.stream_uri,
                    .profile_token = config.profile_token,
                    .profile_name = config.profile_name,
                    .width = config.width,
                    .height = config.height,
                    .frame_rate = config.frame_rate,
                    .bitrate_kbps = config.bitrate_kbps,
                    .gop_length = config.gop_length,
                    .username = config.username,
                    .password = config.password,
                    .realm = config.realm,
                    .nonce_ttl_seconds = config.nonce_ttl_seconds,
                    .replay_ttl_seconds = config.replay_ttl_seconds,
                    .maximum_nonces = config.maximum_nonces,
                    .maximum_replay_records = config.maximum_replay_records,
                    .maximum_message_bytes = config.maximum_message_bytes,
                },
                .http_listen = http_listen,
                .discovery_listen = discovery_listen,
                .discovery_group = discovery_group,
            },
            seed,
        );
        self.* = .{ .server = server };
    }

    pub fn deinit(self: *OnvifRuntime) void {
        self.server.announceBye() catch {};
        self.server.deinit();
        self.* = undefined;
    }
};

pub fn publishOnvifMetrics(
    runtime: *OnvifRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const stats = runtime.server.stats();
    metrics.setCounter(
        "rivulet_onvif_http_requests_total",
        "ONVIF HTTP requests handled by the transport adapter.",
        stats.http_requests_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_soap_requests_total",
        "ONVIF SOAP requests entering the protocol core.",
        stats.onvif.soap_requests,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_discovery_probes_total",
        "ONVIF WS-Discovery Probe requests matched.",
        stats.onvif.discovery_probes,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_discovery_matches_total",
        "ONVIF WS-Discovery ProbeMatches responses generated.",
        stats.onvif.discovery_matches,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_auth_challenges_total",
        "ONVIF HTTP Digest authentication challenges issued.",
        stats.onvif.authentication_challenges,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_auth_failures_total",
        "ONVIF authentication failures.",
        stats.onvif.authentication_failures,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_get_profiles_total",
        "ONVIF GetProfiles responses.",
        stats.onvif.get_profiles,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_get_stream_uri_total",
        "ONVIF GetStreamUri responses.",
        stats.onvif.get_stream_uri,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_soap_faults_total",
        "ONVIF SOAP Fault responses.",
        stats.onvif.soap_faults,
    ) catch {};
}
