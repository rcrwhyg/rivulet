const rivulet_net = @import("rivulet-net");
const rivulet_stun = @import("rivulet_stun");
const rivulet_sdp = @import("rivulet_sdp");

pub fn stunEndpointFromAddress(
    address: rivulet_net.Address,
    port: u16,
) ?rivulet_stun.Endpoint {
    return switch (address) {
        .ip4 => |ip4| if (ip4.bytes[0] == 0 and
            ip4.bytes[1] == 0 and
            ip4.bytes[2] == 0 and
            ip4.bytes[3] == 0)
            null
        else
            .{
                .address = .{ .ipv4 = ip4.bytes },
                .port = port,
            },
        .ip6 => |ip6| blk: {
            var unspecified = true;
            for (ip6.bytes) |byte| {
                if (byte != 0) {
                    unspecified = false;
                    break;
                }
            }
            if (unspecified) break :blk null;
            break :blk .{
                .address = .{ .ipv6 = ip6.bytes },
                .port = port,
            };
        },
    };
}

pub fn addressFromStunEndpoint(
    endpoint: rivulet_stun.Endpoint,
) rivulet_net.Address {
    return switch (endpoint.address) {
        .ipv4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = endpoint.port } },
        .ipv6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = endpoint.port } },
    };
}

pub fn sdpEndpointFromStun(
    endpoint: rivulet_stun.Endpoint,
) rivulet_sdp.Endpoint {
    return .{
        .address = sdpAddressFromStun(endpoint.address),
        .port = endpoint.port,
    };
}

pub fn sdpAddressFromStun(
    address: rivulet_stun.Address,
) rivulet_sdp.Address {
    return switch (address) {
        .ipv4 => |bytes| .{ .ipv4 = bytes },
        .ipv6 => |bytes| .{ .ipv6 = bytes },
    };
}
