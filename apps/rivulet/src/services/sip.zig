const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_server = @import("rivulet-server");

pub const SipRuntime = struct {
    server: rivulet_server.SipServer,

    pub fn init(
        self: *SipRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.SipConfig,
    ) !void {
        const udp_listen: ?rivulet_net.Address =
            if (config.udp_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(config.udp_listen) catch
                    return error.InvalidSipConfig;
        const tcp_listen: ?rivulet_net.Address =
            if (config.tcp_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(config.tcp_listen) catch
                    return error.InvalidSipConfig;
        const credentials = try allocator.alloc(
            rivulet_server.SipCredential,
            config.credentials.len,
        );
        defer allocator.free(credentials);
        for (config.credentials, 0..) |credential, index| {
            credentials[index] = .{
                .username = credential.username,
                .password = credential.password,
            };
        }
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        defer std.crypto.secureZero(u8, &seed);
        const nonce_ttl_us = std.math.mul(
            u64,
            config.nonce_ttl_seconds,
            std.time.us_per_s,
        ) catch return error.InvalidSipConfig;
        const server = try rivulet_server.SipServer.init(
            allocator,
            io,
            .{
                .endpoint = .{
                    .domain = config.domain,
                    .realm = config.realm,
                    .credentials = credentials,
                    .contact_uri = config.contact_uri,
                    .nonce_ttl_us = nonce_ttl_us,
                    .minimum_expires_seconds = config.minimum_expires_seconds,
                    .default_expires_seconds = config.default_expires_seconds,
                    .maximum_expires_seconds = config.maximum_expires_seconds,
                    .maximum_bindings = config.maximum_bindings,
                    .maximum_bindings_per_aor = config.maximum_bindings_per_aor,
                    .maximum_transactions = config.maximum_transactions,
                    .maximum_dialogs = config.maximum_dialogs,
                    .maximum_nonces = config.maximum_nonces,
                    .maximum_replay_records = config.maximum_replay_records,
                    .maximum_messages = config.maximum_messages,
                },
                .udp_listen = udp_listen,
                .tcp_listen = tcp_listen,
                .maximum_message_size = config.maximum_message_size,
                .maximum_tcp_connections = config.maximum_tcp_connections,
            },
            seed,
        );
        self.* = .{
            .server = server,
        };
    }

    pub fn deinit(self: *SipRuntime) void {
        self.server.deinit();
        self.* = undefined;
    }
};
