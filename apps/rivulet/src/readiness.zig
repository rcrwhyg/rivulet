const std = @import("std");
const rivulet_server = @import("rivulet-server");

pub const Readiness = struct {
    control: bool = false,
    srt: bool = false,
    webrtc: bool = false,
    sip_udp: bool = false,
    sip_tcp_listener: bool = false,
    turn: bool = false,
    turn_server_control: bool = false,
    turn_server_raw_ipv4: bool = false,
    turn_server_raw_ipv6: bool = false,
    turn_server_tcp: bool = false,
    onvif_http: bool = false,
    onvif_discovery: bool = false,
};

pub fn poll(
    control_transport: ?*rivulet_server.ControlTransport,
    srt_listener: ?*rivulet_server.SrtUdpListener,
    webrtc_listener: ?*rivulet_server.WebRtcUdpListener,
    sip_server: ?*rivulet_server.SipServer,
    turn_client: ?*rivulet_server.TurnUdpClient,
    turn_server: ?*rivulet_server.TurnUdpServer,
    onvif_server: ?*rivulet_server.OnvifServer,
    turn_server_relays: []bool,
    turn_server_tcp_connections: []bool,
    sip_tcp_connections: []bool,
    timeout_ms: i32,
) !Readiness {
    var descriptors: [
        12 +
            rivulet_server.max_sip_tcp_connections +
            rivulet_server.max_turn_relay_sockets +
            rivulet_server.max_turn_tcp_connections
    ]std.posix.pollfd = undefined;
    var count: usize = 0;
    var control_index: ?usize = null;
    var srt_index: ?usize = null;
    var webrtc_index: ?usize = null;
    var sip_udp_index: ?usize = null;
    var sip_tcp_listener_index: ?usize = null;
    var sip_tcp_start: usize = 0;
    var sip_tcp_count: usize = 0;
    var turn_index: ?usize = null;
    var turn_server_control_index: ?usize = null;
    var turn_server_relay_start: usize = 0;
    var turn_server_relay_count: usize = 0;
    var turn_server_raw_ipv4_index: ?usize = null;
    var turn_server_raw_ipv6_index: ?usize = null;
    var turn_server_tcp_index: ?usize = null;
    var turn_server_tcp_start: usize = 0;
    var turn_server_tcp_count: usize = 0;
    var onvif_http_index: ?usize = null;
    var onvif_discovery_index: ?usize = null;
    for (turn_server_relays) |*ready| ready.* = false;
    for (turn_server_tcp_connections) |*ready| ready.* = false;
    for (sip_tcp_connections) |*ready| ready.* = false;
    if (control_transport) |transport| {
        control_index = count;
        descriptors[count] = .{
            .fd = transport.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (srt_listener) |listener| {
        srt_index = count;
        descriptors[count] = .{
            .fd = listener.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (webrtc_listener) |listener| {
        webrtc_index = count;
        descriptors[count] = .{
            .fd = listener.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (sip_server) |server| {
        if (server.udpFileDescriptor()) |fd| {
            sip_udp_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
        if (server.tcpListenerFileDescriptor()) |fd| {
            sip_tcp_listener_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
        sip_tcp_count = server.tcpConnectionCount();
        if (sip_tcp_connections.len < sip_tcp_count) {
            return error.InvalidArgument;
        }
        sip_tcp_start = count;
        for (0..sip_tcp_count) |connection_index| {
            const fd = server.tcpConnectionFileDescriptor(
                connection_index,
            ) orelse return error.InvalidArgument;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
    }
    if (turn_client) |client| {
        turn_index = count;
        descriptors[count] = .{
            .fd = client.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (turn_server) |server| {
        const relay_count = server.relayCount();
        if (turn_server_relays.len < relay_count) return error.InvalidArgument;
        const tcp_count = server.tcpConnectionCount();
        if (turn_server_tcp_connections.len < tcp_count) {
            return error.InvalidArgument;
        }
        turn_server_control_index = count;
        turn_server_relay_start = count + 1;
        turn_server_relay_count = relay_count;
        const filled = try server.fillPollDescriptors(descriptors[count..]);
        var raw_index = count + 1 + relay_count;
        if (server.rawIcmpFileDescriptor(.ipv4) != null) {
            turn_server_raw_ipv4_index = raw_index;
            raw_index += 1;
        }
        if (server.rawIcmpFileDescriptor(.ipv6) != null) {
            turn_server_raw_ipv6_index = raw_index;
            raw_index += 1;
        }
        if (server.tcpListenerFileDescriptor() != null) {
            turn_server_tcp_index = raw_index;
            raw_index += 1;
        }
        turn_server_tcp_start = raw_index;
        turn_server_tcp_count = tcp_count;
        count += filled;
    }
    if (onvif_server) |server| {
        onvif_http_index = count;
        descriptors[count] = .{
            .fd = server.httpFileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
        if (server.discoveryFileDescriptor()) |fd| {
            onvif_discovery_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
    }
    if (count == 0) return error.NoServices;
    const ready = try std.posix.poll(descriptors[0..count], timeout_ms);
    if (ready == 0) return .{};
    const readiness: Readiness = .{
        .control = if (control_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .srt = if (srt_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .webrtc = if (webrtc_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .sip_udp = if (sip_udp_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .sip_tcp_listener = if (sip_tcp_listener_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn = if (turn_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_control = if (turn_server_control_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_raw_ipv4 = if (turn_server_raw_ipv4_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_raw_ipv6 = if (turn_server_raw_ipv6_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_tcp = if (turn_server_tcp_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .onvif_http = if (onvif_http_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .onvif_discovery = if (onvif_discovery_index) |index|
            descriptors[index].revents != 0
        else
            false,
    };
    for (0..turn_server_relay_count) |relay_index| {
        turn_server_relays[relay_index] =
            descriptors[turn_server_relay_start + relay_index].revents != 0;
    }
    for (0..turn_server_tcp_count) |connection_index| {
        turn_server_tcp_connections[connection_index] =
            descriptors[turn_server_tcp_start + connection_index].revents != 0;
    }
    for (0..sip_tcp_count) |connection_index| {
        sip_tcp_connections[connection_index] =
            descriptors[sip_tcp_start + connection_index].revents != 0;
    }
    return readiness;
}
