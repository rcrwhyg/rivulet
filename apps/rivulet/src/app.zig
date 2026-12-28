const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_observability = @import("rivulet-observability");
const rivulet_server = @import("rivulet-server");
const clock = @import("clock.zig");
const metrics_history = @import("metrics_history.zig");
const readiness = @import("readiness.zig");
const signals = @import("signals.zig");
const gb28181 = @import("services/gb28181.zig");
const onvif = @import("services/onvif.zig");
const sip = @import("services/sip.zig");
const srt = @import("services/srt.zig");
const turn = @import("services/turn.zig");
const turn_server = @import("services/turn_server.zig");
const webrtc = @import("services/webrtc.zig");

pub const Application = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: *const rivulet_config.Config,
    metrics: *rivulet_observability.MetricRegistry,
    persistence: ?*metrics_history.MetricsHistoryRuntime = null,
    srt: ?*srt.SrtRuntime = null,
    webrtc: ?*webrtc.WebRtcRuntime = null,
    turn: ?*turn.TurnRuntime = null,
    turn_server: ?*turn_server.TurnServerRuntime = null,
    sip: ?*sip.SipRuntime = null,
    gb28181: ?*gb28181.Gb28181Runtime = null,
    onvif: ?*onvif.OnvifRuntime = null,
    control: ?rivulet_server.ControlServer = null,
    control_transport: ?*rivulet_server.ControlTransport = null,

    pub fn init(
        self: *Application,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: *const rivulet_config.Config,
        events: *rivulet_observability.EventBus,
        metrics: *rivulet_observability.MetricRegistry,
        registry: *rivulet_server.Registry,
    ) !void {
        self.* = .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .metrics = metrics,
        };
        errdefer self.deinit();

        try metrics.setGauge(
            "rivulet_metric_history_persistence_enabled",
            "Whether metric-history file persistence is enabled.",
            @floatFromInt(@intFromBool(config.metrics_history.enabled)),
        );
        if (config.metrics_history.enabled) {
            const runtime = try allocator.create(
                metrics_history.MetricsHistoryRuntime,
            );
            errdefer allocator.destroy(runtime);
            try runtime.init(
                allocator,
                io,
                events,
                config.metrics_history,
                clock.readMonotonicNs(io),
            );
            errdefer runtime.deinit();
            if (runtime.restored_generation) |generation| {
                std.debug.print(
                    "restored metric history from generation {d}\n",
                    .{generation},
                );
            }
            try runtime.publishMetrics(metrics);
            self.persistence = runtime;
        }

        try metrics.setGauge(
            "rivulet_srt_enabled",
            "Whether the SRT UDP listener is enabled.",
            @floatFromInt(@intFromBool(config.srt.enabled)),
        );
        if (config.srt.enabled) {
            const runtime = try allocator.create(srt.SrtRuntime);
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, io, registry, config.srt);
            errdefer runtime.deinit();
            srt.publishSrtMetrics(runtime, metrics);
            std.debug.print(
                "SRT UDP listener on {f}\n",
                .{runtime.listener.localAddress()},
            );
            self.srt = runtime;
        }

        try metrics.setGauge(
            "rivulet_webrtc_enabled",
            "Whether the WebRTC UDP listener and WHIP/WHEP routes are enabled.",
            @floatFromInt(@intFromBool(config.webrtc.enabled)),
        );
        if (config.webrtc.enabled) {
            const runtime = try allocator.create(webrtc.WebRtcRuntime);
            errdefer allocator.destroy(runtime);
            try runtime.init(
                allocator,
                io,
                registry,
                config.limits,
                config.webrtc,
            );
            errdefer runtime.deinit();
            webrtc.publishWebRtcMetrics(runtime, metrics);
            std.debug.print(
                "WebRTC UDP listener on {f}\n",
                .{runtime.listener.localAddress()},
            );
            self.webrtc = runtime;
        }

        var turn_random = std.Random.DefaultPrng.init(0x5455524e);
        try metrics.setGauge(
            "rivulet_turn_enabled",
            "Whether the external TURN UDP client runtime is enabled.",
            @floatFromInt(@intFromBool(config.turn.enabled)),
        );
        if (config.turn.enabled) {
            const runtime = try allocator.create(turn.TurnRuntime);
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, io, config.turn, turn_random.random());
            errdefer runtime.deinit();
            const now_ns = clock.readMonotonicNs(io);
            try runtime.start(@divTrunc(now_ns, std.time.ns_per_us));
            turn.publishTurnMetrics(runtime, metrics);
            std.debug.print(
                "TURN UDP client targeting {f}\n",
                .{runtime.client.serverAddress()},
            );
            self.turn = runtime;
        }
        if (self.webrtc) |webrtc_runtime| {
            if (self.turn) |turn_runtime| {
                try webrtc_runtime.setTurnClient(&turn_runtime.client);
            }
        }

        try metrics.setGauge(
            "rivulet_turn_server_enabled",
            "Whether the TURN UDP relay server is enabled.",
            @floatFromInt(@intFromBool(config.turn_server.enabled)),
        );
        if (config.turn_server.enabled) {
            const runtime = try allocator.create(
                turn_server.TurnServerRuntime,
            );
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, io, config.turn_server);
            errdefer runtime.deinit();
            turn_server.publishTurnServerMetrics(runtime, metrics);
            std.debug.print(
                "TURN UDP server listening on {f}\n",
                .{runtime.server.controlAddress()},
            );
            self.turn_server = runtime;
        }

        try metrics.setGauge(
            "rivulet_sip_enabled",
            "Whether the SIP service is enabled.",
            @floatFromInt(@intFromBool(config.sip.enabled)),
        );
        if (config.sip.enabled) {
            const runtime = try allocator.create(sip.SipRuntime);
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, io, config.sip);
            errdefer runtime.deinit();
            if (runtime.server.udpAddress()) |address| {
                std.debug.print("SIP UDP listener on {f}\n", .{address});
            }
            if (runtime.server.tcpAddress()) |address| {
                std.debug.print("SIP TCP listener on {f}\n", .{address});
            }
            self.sip = runtime;
        }

        try metrics.setGauge(
            "rivulet_gb28181_enabled",
            "Whether GB28181 signaling is enabled.",
            @floatFromInt(@intFromBool(config.gb28181.enabled)),
        );
        if (config.gb28181.enabled) {
            const sip_runtime = self.sip orelse return error.InvalidState;
            const runtime = try allocator.create(gb28181.Gb28181Runtime);
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, config.gb28181, config.sip.domain);
            errdefer runtime.deinit();
            sip_runtime.server.setMessageHandler(runtime.messageHandler());
            sip_runtime.server.setAllowRegisteredMessageWithoutAuth(true);
            gb28181.publishGb28181Metrics(runtime, metrics);
            std.debug.print(
                "GB28181 signaling enabled for platform {s}\n",
                .{config.gb28181.platform_id},
            );
            self.gb28181 = runtime;
        }

        try metrics.setGauge(
            "rivulet_onvif_enabled",
            "Whether the ONVIF server and WS-Discovery listener are enabled.",
            @floatFromInt(@intFromBool(config.onvif.enabled)),
        );
        if (config.onvif.enabled) {
            const runtime = try allocator.create(onvif.OnvifRuntime);
            errdefer allocator.destroy(runtime);
            try runtime.init(allocator, io, config.onvif);
            errdefer runtime.deinit();
            runtime.server.announceHello() catch |err| {
                std.debug.print(
                    "ONVIF WS-Discovery Hello failed: {t}\n",
                    .{err},
                );
            };
            onvif.publishOnvifMetrics(runtime, metrics);
            std.debug.print(
                "ONVIF HTTP listener on {f}\n",
                .{runtime.server.httpAddress()},
            );
            if (runtime.server.discoveryAddress()) |address| {
                std.debug.print(
                    "ONVIF WS-Discovery listener on {f}\n",
                    .{address},
                );
            }
            self.onvif = runtime;
        }

        self.control = rivulet_server.ControlServer.init(
            allocator,
            config,
            registry,
            events,
            metrics,
        );
        const control = &self.control.?;
        if (self.persistence) |runtime| {
            control.setMetricsHistory(&runtime.history, runtime.clock());
        }
        if (self.srt) |runtime| {
            control.setProtocolMetrics(runtime.listener.protocolMetrics());
            control.setListenerMetrics(
                runtime,
                srt.SrtListenerMetricsContext.refresh,
            );
        }
        if (self.webrtc) |runtime| {
            control.setWebRtcSignaling(&runtime.signaling);
        }

        if (config.control.enabled) {
            const address = rivulet_net.Address.parseLiteral(
                config.control.listen,
            ) catch {
                std.debug.print(
                    "invalid control listen address: {s}\n",
                    .{config.control.listen},
                );
                std.process.exit(2);
            };
            const transport = try allocator.create(
                rivulet_server.ControlTransport,
            );
            errdefer allocator.destroy(transport);
            transport.* = rivulet_server.ControlTransport.listen(
                allocator,
                io,
                address,
                control,
            ) catch |err| {
                std.debug.print("cannot listen on {s}: {t}\n", .{
                    config.control.listen,
                    err,
                });
                std.process.exit(2);
            };
            std.debug.print(
                "Rivulet Control API v0 listening on {f}\n",
                .{transport.localAddress()},
            );
            self.control_transport = transport;
        }
    }

    pub fn deinit(self: *Application) void {
        if (self.control_transport) |transport| {
            transport.close();
            self.allocator.destroy(transport);
            self.control_transport = null;
        }
        if (self.onvif) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.onvif = null;
        }
        if (self.gb28181) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.gb28181 = null;
        }
        if (self.sip) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.sip = null;
        }
        if (self.turn_server) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.turn_server = null;
        }
        if (self.turn) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.turn = null;
        }
        if (self.webrtc) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.webrtc = null;
        }
        if (self.srt) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.srt = null;
        }
        if (self.persistence) |runtime| {
            runtime.deinit();
            self.allocator.destroy(runtime);
            self.persistence = null;
        }
        self.control = null;
    }

    pub fn serveOnce(self: *Application) !u16 {
        const transport = self.control_transport orelse
            return error.InvalidState;
        return transport.serveOnce();
    }

    pub fn run(self: *Application) !void {
        const control = &(self.control orelse return error.InvalidState);
        const srt_runtime = self.srt;
        const webrtc_runtime = self.webrtc;
        const turn_runtime = self.turn;
        const turn_server_runtime = self.turn_server;
        const sip_runtime = self.sip;
        const gb28181_runtime = self.gb28181;
        const onvif_runtime = self.onvif;
        const persistence = self.persistence;
        const control_transport = self.control_transport;
        const allocator = self.allocator;
        const io = self.io;
        const config = self.config;
        const metrics = self.metrics;

        signals.installShutdownHandlers();
        std.debug.print("ready; send SIGTERM/SIGINT to stop\n", .{});
        const srt_peer_timeout_ns = std.math.mul(
            u64,
            config.srt.peer_timeout_ms,
            std.time.ns_per_ms,
        ) catch std.math.maxInt(u64);
        const srt_listener = if (srt_runtime) |runtime| &runtime.listener else null;
        const webrtc_peer_timeout_ns = std.math.mul(
            u64,
            config.webrtc.peer_timeout_ms,
            std.time.ns_per_ms,
        ) catch std.math.maxInt(u64);
        const webrtc_listener = if (webrtc_runtime) |runtime|
            &runtime.listener
        else
            null;
        var turn_server_relays: [rivulet_server.max_turn_relay_sockets]bool =
            @splat(false);
        var turn_server_tcp_connections: [
            rivulet_server.max_turn_tcp_connections
        ]bool = @splat(false);
        var sip_tcp_connections: [
            rivulet_server.max_sip_tcp_connections
        ]bool = @splat(false);
        while (!control.isShutdownRequested() and !signals.shutdownRequested()) {
            const now_ns = clock.readMonotonicNs(io);
            const now_us = @divTrunc(now_ns, std.time.ns_per_us);
            const srt_deadline_ns = if (srt_listener) |listener|
                listener.nextTimerDeadlineNs(now_us, now_ns, srt_peer_timeout_ns)
            else
                null;
            const webrtc_deadline_ns = if (webrtc_listener) |listener|
                listener.nextTimerDeadlineNs(
                    now_us,
                    now_ns,
                    webrtc_peer_timeout_ns,
                )
            else
                null;
            const turn_deadline_ns: ?u64 = if (turn_runtime) |runtime| blk: {
                const deadline_us = runtime.nextTimerDeadlineUs() orelse break :blk null;
                break :blk std.math.mul(
                    u64,
                    deadline_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
            } else null;
            const turn_server_deadline_ns: ?u64 =
                if (turn_server_runtime) |runtime| blk: {
                    const deadline_us = runtime.server.nextTimerDeadlineUs() orelse
                        break :blk null;
                    break :blk std.math.mul(
                        u64,
                        deadline_us,
                        std.time.ns_per_us,
                    ) catch std.math.maxInt(u64);
                } else null;
            const sip_deadline_ns: ?u64 = if (sip_runtime) |runtime| blk: {
                const deadline_us = runtime.server.nextTimerDeadlineUs() orelse
                    break :blk null;
                break :blk std.math.mul(
                    u64,
                    deadline_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
            } else null;
            const gb28181_deadline_ns: ?u64 =
                if (gb28181_runtime) |runtime| blk: {
                    const deadline_us = runtime.signaling
                        .nextTimerDeadlineUs() orelse break :blk null;
                    break :blk std.math.mul(
                        u64,
                        deadline_us,
                        std.time.ns_per_us,
                    ) catch std.math.maxInt(u64);
                } else null;
            const onvif_deadline_ns: ?u64 =
                if (onvif_runtime) |runtime| blk: {
                    const deadline_us = runtime.server
                        .nextTimerDeadlineUs() orelse break :blk null;
                    break :blk std.math.mul(
                        u64,
                        deadline_us,
                        std.time.ns_per_us,
                    ) catch std.math.maxInt(u64);
                } else null;
            const service_deadline_ns = clock.earliestDeadline(
                clock.earliestDeadline(srt_deadline_ns, webrtc_deadline_ns),
                clock.earliestDeadline(
                    clock.earliestDeadline(turn_deadline_ns, turn_server_deadline_ns),
                    clock.earliestDeadline(
                        clock.earliestDeadline(sip_deadline_ns, gb28181_deadline_ns),
                        onvif_deadline_ns,
                    ),
                ),
            );
            const ready = readiness.poll(
                control_transport,
                srt_listener,
                webrtc_listener,
                if (sip_runtime) |runtime| &runtime.server else null,
                if (turn_runtime) |runtime| &runtime.client else null,
                if (turn_server_runtime) |runtime| &runtime.server else null,
                if (onvif_runtime) |runtime| &runtime.server else null,
                &turn_server_relays,
                &turn_server_tcp_connections,
                &sip_tcp_connections,
                clock.boundedPollTimeoutMs(service_deadline_ns, now_ns, 250),
            ) catch |err| {
                std.debug.print("service readiness poll failed: {t}\n", .{err});
                break;
            };
            if (srt_runtime) |runtime| {
                if (ready.srt) {
                    _ = runtime.listener.receiveAndDispatchBatch(
                        now_us,
                        now_ns,
                        config.srt.receive_batch_max,
                    ) catch |err| {
                        std.debug.print("SRT receive failed: {t}\n", .{err});
                    };
                }
                _ = runtime.listener.pollTimers(
                    now_us,
                    now_ns,
                    srt_peer_timeout_ns,
                ) catch |err| {
                    std.debug.print("SRT timer processing failed: {t}\n", .{err});
                };
                srt.publishSrtMetrics(runtime, metrics);
            }
            if (webrtc_runtime) |runtime| {
                if (ready.webrtc) {
                    _ = runtime.listener.receiveAndDispatchBatch(
                        now_us,
                        now_ns,
                        config.webrtc.receive_batch_max,
                    ) catch |err| {
                        std.debug.print("WebRTC receive failed: {t}\n", .{err});
                    };
                }
                _ = runtime.listener.pollTimers(
                    now_us,
                    now_ns,
                    webrtc_peer_timeout_ns,
                ) catch |err| {
                    std.debug.print("WebRTC timer processing failed: {t}\n", .{err});
                };
                runtime.pollOutbound(now_us) catch |err| {
                    std.debug.print("WebRTC outbound delivery failed: {t}\n", .{err});
                };
                webrtc.publishWebRtcMetrics(runtime, metrics);
            }
            if (sip_runtime) |runtime| {
                if (ready.sip_udp) {
                    _ = runtime.server.receiveAndDispatchUdp(
                        now_us,
                    ) catch |err| {
                        std.debug.print("SIP UDP receive failed: {t}\n", .{err});
                    };
                }
                if (ready.sip_tcp_listener) {
                    _ = runtime.server.acceptTcpConnection() catch |err| {
                        std.debug.print("SIP TCP accept failed: {t}\n", .{err});
                    };
                }
                var tcp_index = runtime.server.tcpConnectionCount();
                while (tcp_index > 0) {
                    tcp_index -= 1;
                    if (!sip_tcp_connections[tcp_index]) continue;
                    _ = runtime.server.receiveAndDispatchTcp(
                        tcp_index,
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "SIP TCP receive failed: {t}\n",
                            .{err},
                        );
                        if (tcp_index < runtime.server.tcpConnectionCount()) {
                            runtime.server.closeTcpConnection(tcp_index);
                        }
                    };
                }
                runtime.server.pollTimers(now_us) catch |err| {
                    std.debug.print("SIP timer processing failed: {t}\n", .{err});
                };
            }
            if (gb28181_runtime) |runtime| {
                runtime.signaling.poll(now_us);
                if (sip_runtime) |sip_service| {
                    runtime.pollQueries(&sip_service.server, now_us) catch |err| {
                        std.debug.print(
                            "GB28181 query dispatch failed: {t}\n",
                            .{err},
                        );
                    };
                }
                gb28181.publishGb28181Metrics(runtime, metrics);
            }
            if (onvif_runtime) |runtime| {
                if (ready.onvif_http) {
                    _ = runtime.server.serveOnce(now_us) catch |err| {
                        std.debug.print(
                            "ONVIF HTTP receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                if (ready.onvif_discovery) {
                    _ = runtime.server.receiveDiscovery() catch |err| {
                        std.debug.print(
                            "ONVIF discovery receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                runtime.server.pollTimers(now_us);
                onvif.publishOnvifMetrics(runtime, metrics);
            }
            if (turn_runtime) |runtime| {
                if (ready.turn) {
                    const received_optional = runtime.receiveAndDispatch(
                        now_us,
                    ) catch |err| blk: {
                        std.debug.print("TURN receive failed: {t}\n", .{err});
                        break :blk null;
                    };
                    if (received_optional) |received_value| {
                        var received = received_value;
                        defer received.deinit(allocator);
                        if (webrtc_runtime != null and received.icmp == null) {
                            const webrtc_service = webrtc_runtime.?;
                            webrtc_service.dispatchRelayedData(
                                &received,
                                now_us,
                                now_ns,
                            ) catch |err| {
                                std.debug.print(
                                    "WebRTC relayed dispatch failed: {t}\n",
                                    .{err},
                                );
                            };
                        }
                    }
                }
                _ = runtime.pollTimers(now_us) catch |err| {
                    std.debug.print("TURN timer processing failed: {t}\n", .{err});
                };
                if (webrtc_runtime) |webrtc_service| {
                    webrtc_service.syncTurnRelayCandidate(now_us);
                }
                turn.publishTurnMetrics(runtime, metrics);
            }
            if (turn_server_runtime) |runtime| {
                if (ready.turn_server_tcp) {
                    _ = runtime.server.acceptTcpConnection() catch |err| {
                        std.debug.print(
                            "TURN server TCP accept failed: {t}\n",
                            .{err},
                        );
                    };
                }
                if (ready.turn_server_control) {
                    _ = runtime.server.receiveAndDispatchControl(
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "TURN server control receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                for (0..runtime.server.relayCount()) |relay_index| {
                    if (!turn_server_relays[relay_index]) continue;
                    _ = runtime.server.receiveAndDispatchRelay(
                        relay_index,
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "TURN server relay receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                if (ready.turn_server_raw_ipv4) {
                    _ = runtime.server.receiveAndDispatchRawIcmp(
                        .ipv4,
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "TURN server raw IPv4 ICMP receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                if (ready.turn_server_raw_ipv6) {
                    _ = runtime.server.receiveAndDispatchRawIcmp(
                        .ipv6,
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "TURN server raw IPv6 ICMP receive failed: {t}\n",
                            .{err},
                        );
                    };
                }
                var tcp_index = runtime.server.tcpConnectionCount();
                while (tcp_index > 0) {
                    tcp_index -= 1;
                    if (!turn_server_tcp_connections[tcp_index]) continue;
                    _ = runtime.server.receiveAndDispatchTcp(
                        tcp_index,
                        now_us,
                    ) catch |err| {
                        std.debug.print(
                            "TURN server TCP receive failed: {t}\n",
                            .{err},
                        );
                        runtime.server.closeTcpConnection(tcp_index);
                    };
                }
                _ = runtime.server.pollTimers(now_us);
                turn_server.publishTurnServerMetrics(runtime, metrics);
            }
            if (ready.control) {
                const transport = control_transport orelse continue;
                const status = transport.serveOnce() catch |err| {
                    std.debug.print("request failed: {t}\n", .{err});
                    continue;
                };
                std.debug.print("served request with status {d}\n", .{status});
            }
            if (persistence) |runtime| metrics_history.pollMetricsHistory(runtime, metrics);
        }
        if (srt_runtime) |runtime| {
            const now_ns = clock.readMonotonicNs(io);
            _ = runtime.listener.closeAll(.{
                .now_us = now_ns / std.time.ns_per_us,
                .now_ns = now_ns,
            }) catch |err| {
                std.debug.print("SRT listener close failed: {t}\n", .{err});
            };
            srt.publishSrtMetrics(runtime, metrics);
        }
        if (webrtc_runtime) |runtime| {
            const now_ns = clock.readMonotonicNs(io);
            _ = runtime.listener.closeAll(now_ns) catch |err| {
                std.debug.print("WebRTC listener close failed: {t}\n", .{err});
            };
            webrtc.publishWebRtcMetrics(runtime, metrics);
        }
        if (turn_runtime) |runtime| {
            const now_ns = clock.readMonotonicNs(io);
            runtime.shutdown(@divTrunc(now_ns, std.time.ns_per_us));
            turn.publishTurnMetrics(runtime, metrics);
        }
        if (turn_server_runtime) |runtime| {
            turn_server.publishTurnServerMetrics(runtime, metrics);
        }
        if (persistence) |runtime| {
            runtime.store.save(&runtime.history) catch |err| {
                std.debug.print("final metric history save failed: {t}\n", .{err});
            };
        }
        std.debug.print("shutdown complete\n", .{});
    }
};
