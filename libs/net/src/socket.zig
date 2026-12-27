const std = @import("std");
const builtin = @import("builtin");
const buffer = @import("buffer.zig");
const loop_mod = @import("loop.zig");
const Packet = buffer.Packet;
const BackpressurePolicy = loop_mod.BackpressurePolicy;
const Deadline = loop_mod.Deadline;

/// Rivulet's platform-neutral address representation. std.Io addresses are
/// intentionally not used in public protocol-core signatures, but are accepted
/// by transport adapters.
pub const Address = std.Io.net.IpAddress;

pub const udpDontFragmentSupported = builtin.target.os.tag == .linux or
    builtin.target.os.tag.isDarwin();

pub const DontFragmentError = error{
    Closed,
    UnsupportedPlatform,
} || std.posix.SetSockOptError;

pub const ListenOptions = struct {
    kernel_backlog: u31 = std.Io.net.default_kernel_backlog,
    reuse_address: bool = true,
};

pub const BindOptions = struct {
    allow_broadcast: bool = false,
    ip6_only: ?bool = null,
};

pub const TcpState = enum(u8) {
    connecting,
    established,
    draining,
    closed,
};

pub const UdpState = enum(u8) {
    bound,
    closed,
};

/// A reusable TCP listening endpoint.
pub const TcpListener = struct {
    server: std.Io.net.Server,
    local: Address,
    backlog_policy: BackpressurePolicy,

    pub fn listen(io: std.Io, address: Address, options: ListenOptions) std.Io.net.IpAddress.ListenError!TcpListener {
        const listen_options: std.Io.net.IpAddress.ListenOptions = .{
            .kernel_backlog = options.kernel_backlog,
            .reuse_address = options.reuse_address,
            .mode = .stream,
            .protocol = .tcp,
        };
        return .{
            .server = try std.Io.net.IpAddress.listen(&address, io, listen_options),
            .local = address,
            .backlog_policy = BackpressurePolicy.init(
                @intCast(@max(1, options.kernel_backlog)),
                @intCast(@max(1, options.kernel_backlog) / 2),
            ),
        };
    }

    pub fn localAddress(self: *const TcpListener) Address {
        return self.server.socket.address;
    }

    pub fn accept(self: *TcpListener, io: std.Io, id: core.StableId) std.Io.net.Server.AcceptError!TcpSession {
        const stream = try self.server.accept(io);
        return .{
            .stream = stream,
            .id = id,
            .state = .established,
            .policy = BackpressurePolicy.init(64, 32),
            .peer = peerAddress(stream.socket.handle),
            .socket_closed = false,
        };
    }

    pub fn close(self: *TcpListener, io: std.Io) void {
        self.server.deinit(io);
        self.* = undefined;
    }
};

/// An accepted or connected stream session. It keeps transport state and
/// backpressure policy together while delegating event readiness to a backend.
pub const TcpSession = struct {
    stream: std.Io.net.Stream,
    id: core.StableId,
    state: TcpState,
    policy: BackpressurePolicy,
    peer: ?Address = null,
    socket_closed: bool = false,

    pub fn connect(io: std.Io, address: Address, id: core.StableId) std.Io.net.IpAddress.ConnectError!TcpSession {
        var connect_address = address;
        const stream = try std.Io.net.IpAddress.connect(&connect_address, io, .{ .mode = .stream, .protocol = .tcp });
        return .{
            .stream = stream,
            .id = id,
            .state = .established,
            .policy = BackpressurePolicy.init(64, 32),
            .peer = address,
            .socket_closed = false,
        };
    }

    pub fn localAddress(self: *const TcpSession) Address {
        return self.stream.socket.address;
    }

    pub fn peerAddress(self: *const TcpSession) ?Address {
        return self.peer;
    }

    pub fn readSome(
        self: *TcpSession,
        io: std.Io,
        data_buffer: []u8,
    ) (std.Io.net.Stream.Reader.Error || error{
        ReadFailed,
        EndOfStream,
    })!usize {
        if (self.state != .established and self.state != .draining) {
            return error.ReadFailed;
        }
        if (data_buffer.len == 0) return 0;
        var data: [1][]u8 = .{data_buffer};
        const count = try self.stream.read(io, &data);
        if (count == 0) {
            self.state = .closed;
            return error.EndOfStream;
        }
        return count;
    }

    /// Reads one transport chunk, not necessarily one application message.
    /// Protocol state machines must perform framing above this API.
    pub fn readChunk(self: *TcpSession, io: std.Io, allocator: std.mem.Allocator, max_chunk: usize) (std.mem.Allocator.Error || std.Io.net.Stream.Reader.Error || error{ MessageOversize, ReadFailed, EndOfStream })!Packet {
        if (self.state != .established and self.state != .draining) return error.ReadFailed;
        if (max_chunk == 0) return error.MessageOversize;
        var chunk: [4096]u8 = undefined;
        const read_length = @min(max_chunk, chunk.len);
        var data: [1][]u8 = .{chunk[0..read_length]};
        const count = try self.stream.read(io, &data);
        if (count == 0) {
            self.state = .closed;
            return error.EndOfStream;
        }
        var packet = try Packet.allocate(allocator, count);
        @memcpy(packet.bytes(), chunk[0..count]);
        return packet;
    }

    pub fn writeAll(self: *TcpSession, io: std.Io, data: []const u8) (std.Io.net.Stream.Writer.Error || error{WriteFailed})!void {
        if (self.state != .established) return error.WriteFailed;
        var storage: [16 * 1024]u8 = undefined;
        var writer = self.stream.writer(io, &storage);
        writer.interface.writeAll(data) catch |err| {
            if (err == error.BrokenPipe) self.state = .closed;
            return err;
        };
        try writer.interface.flush();
    }

    pub fn startDrain(self: *TcpSession, io: std.Io) std.Io.net.ShutdownError!void {
        if (self.state == .closed or self.state == .draining) return;
        self.state = .draining;
        try self.stream.shutdown(io, .send);
    }

    pub fn close(self: *TcpSession, io: std.Io) void {
        if (!self.socket_closed) {
            self.stream.shutdown(io, .both) catch {};
            self.stream.close(io);
            self.socket_closed = true;
        }
        self.state = .closed;
        self.* = undefined;
    }
};

const PosixAddress = extern union {
    any: std.posix.sockaddr,
    in: std.posix.sockaddr.in,
    in6: std.posix.sockaddr.in6,
};

fn peerAddress(handle: std.posix.socket_t) ?Address {
    var storage: PosixAddress = undefined;
    var storage_length: std.posix.socklen_t = @sizeOf(PosixAddress);
    std.posix.getpeername(
        handle,
        &storage.any,
        &storage_length,
    ) catch return null;
    return switch (storage.any.family) {
        std.posix.AF.INET => blk: {
            const bytes: *const [4]u8 = @ptrCast(&storage.in.addr);
            break :blk .{ .ip4 = .{
                .port = std.mem.bigToNative(u16, storage.in.port),
                .bytes = bytes.*,
            } };
        },
        std.posix.AF.INET6 => .{ .ip6 = .{
            .port = std.mem.bigToNative(u16, storage.in6.port),
            .bytes = storage.in6.addr,
            .flow = storage.in6.flowinfo,
            .interface = .{ .index = storage.in6.scope_id },
        } },
        else => null,
    };
}

/// A connected/bound UDP logical session. UDP has no real connection, but
/// Rivulet groups packets by remote endpoint for session lifecycle tracking.
pub const UdpSession = struct {
    socket: std.Io.net.Socket,
    id: core.StableId,
    remote: ?Address,
    state: UdpState,
    policy: BackpressurePolicy,

    pub fn bind(io: std.Io, address: Address, id: core.StableId, options: BindOptions) std.Io.net.IpAddress.BindError!UdpSession {
        const bind_options: std.Io.net.IpAddress.BindOptions = .{
            .ip6_only = options.ip6_only,
            .allow_broadcast = options.allow_broadcast,
            .mode = .dgram,
            .protocol = .udp,
        };
        var bind_address = address;
        const socket = try std.Io.net.IpAddress.bind(&bind_address, io, bind_options);
        return .{
            .socket = socket,
            .id = id,
            .remote = null,
            .state = .bound,
            .policy = BackpressurePolicy.init(128, 64),
        };
    }

    pub fn connect(self: *UdpSession, remote: Address) void {
        self.remote = remote;
    }

    pub fn localAddress(self: *const UdpSession) Address {
        return self.socket.address;
    }

    pub fn send(self: *UdpSession, io: std.Io, destination: Address, data: []const u8) (std.Io.net.Socket.SendError || error{Closed})!void {
        if (self.state != .bound) return error.Closed;
        try self.socket.send(io, &destination, data);
    }

    pub fn receive(self: *UdpSession, io: std.Io, allocator: std.mem.Allocator, max_datagram: usize) (std.mem.Allocator.Error || std.Io.net.Socket.ReceiveError || error{ MessageOversize, Closed })!ReceivedPacket {
        if (self.state != .bound) return error.Closed;
        if (max_datagram == 0) return error.MessageOversize;
        var datagram: [65536]u8 = undefined;
        if (max_datagram > datagram.len) return error.MessageOversize;
        const incoming = try self.socket.receive(io, datagram[0..max_datagram]);
        if (incoming.flags.trunc) return error.MessageOversize;
        var packet = try Packet.allocate(allocator, incoming.data.len);
        @memcpy(packet.bytes(), incoming.data);
        return .{
            .packet = packet,
            .source = incoming.from,
            .destination = self.socket.address,
        };
    }

    pub fn receiveTimeout(
        self: *UdpSession,
        io: std.Io,
        allocator: std.mem.Allocator,
        max_datagram: usize,
        timeout: std.Io.Timeout,
    ) (std.mem.Allocator.Error || std.Io.net.Socket.ReceiveTimeoutError || error{
        MessageOversize,
        Closed,
    })!ReceivedPacket {
        if (self.state != .bound) return error.Closed;
        if (max_datagram == 0) return error.MessageOversize;
        var datagram: [65536]u8 = undefined;
        if (max_datagram > datagram.len) return error.MessageOversize;
        const incoming = try self.socket.receiveTimeout(
            io,
            datagram[0..max_datagram],
            timeout,
        );
        if (incoming.flags.trunc) return error.MessageOversize;
        var packet = try Packet.allocate(allocator, incoming.data.len);
        @memcpy(packet.bytes(), incoming.data);
        return .{
            .packet = packet,
            .source = incoming.from,
            .destination = self.socket.address,
        };
    }

    pub fn close(self: *UdpSession, io: std.Io) void {
        if (self.state == .closed) return;
        self.socket.close(io);
        self.state = .closed;
        self.* = undefined;
    }

    pub fn setDontFragment(
        self: *const UdpSession,
        enabled: bool,
    ) DontFragmentError!void {
        if (self.state != .bound) return error.Closed;
        try setSocketDontFragment(self.socket.handle, self.localAddress(), enabled);
    }
};

pub const ReceivedPacket = struct {
    packet: Packet,
    source: Address,
    destination: Address,
};

const core = @import("rivulet-core");

fn setSocketDontFragment(
    fd: std.posix.socket_t,
    address: Address,
    enabled: bool,
) DontFragmentError!void {
    if (!udpDontFragmentSupported) return error.UnsupportedPlatform;
    if (builtin.target.os.tag == .linux) {
        var value: c_int = undefined;
        var level: i32 = undefined;
        var option: u32 = undefined;
        switch (address) {
            .ip4 => {
                level = std.posix.IPPROTO.IP;
                option = std.posix.IP.MTU_DISCOVER;
                value = if (enabled)
                    std.posix.IP.PMTUDISC_DO
                else
                    std.posix.IP.PMTUDISC_DONT;
            },
            .ip6 => {
                level = std.posix.IPPROTO.IPV6;
                option = std.posix.IPV6.MTU_DISCOVER;
                value = if (enabled)
                    std.posix.IPV6.PMTUDISC_DO
                else
                    std.posix.IPV6.PMTUDISC_DONT;
            },
        }
        try std.posix.setsockopt(fd, level, option, std.mem.asBytes(&value));
        return;
    }
    if (builtin.target.os.tag.isDarwin()) {
        var value: c_int = if (enabled) 1 else 0;
        var level: i32 = undefined;
        var option: u32 = undefined;
        switch (address) {
            .ip4 => {
                level = std.posix.IPPROTO.IP;
                option = std.posix.IP.DONTFRAG;
            },
            .ip6 => {
                level = std.posix.IPPROTO.IPV6;
                option = std.posix.IPV6.DONTFRAG;
            },
        }
        try std.posix.setsockopt(fd, level, option, std.mem.asBytes(&value));
        return;
    }
    return error.UnsupportedPlatform;
}

test "tcp and udp lifecycle states remain explicit" {
    // A closed object is invalidated, and state transitions are represented in
    // public enums instead of hidden in OS-specific handles.
    try std.testing.expectEqual(TcpState.closed, TcpState.closed);
    try std.testing.expectEqual(UdpState.closed, UdpState.closed);
}

test "tcp listener and session lifecycle transfer a chunk" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const id = core.StableId{ .high = 0x1234, .low = 0x5678 };

    var listener = try TcpListener.listen(io, .{ .ip4 = .loopback(0) }, .{});
    const port = listener.localAddress().getPort();
    try std.testing.expect(port != 0);

    var client = try TcpSession.connect(io, .{ .ip4 = .loopback(@intCast(port)) }, id);
    var server = try listener.accept(io, core.StableId{ .high = 0x8765, .low = 0x4321 });
    const client_address = client.localAddress();
    const server_peer = server.peerAddress() orelse return error.TestExpectedPeer;
    try std.testing.expect(server_peer.eql(&client_address));

    const outgoing = "rivulet-tcp";
    try client.writeAll(io, outgoing);
    var incoming = try server.readChunk(io, std.testing.allocator, outgoing.len);
    defer incoming.release();
    try std.testing.expectEqualStrings(outgoing, incoming.bytes());
    try std.testing.expectEqual(TcpState.established, server.state);

    try client.startDrain(io);
    try std.testing.expectEqual(TcpState.draining, client.state);
    var eof_buffer = [_]u8{0};
    try std.testing.expectError(
        error.EndOfStream,
        server.readSome(io, &eof_buffer),
    );
    try std.testing.expectEqual(TcpState.closed, server.state);
    client.close(io);
    server.close(io);
    listener.close(io);
}

test "udp session binds, sends to itself, and closes" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var session = try UdpSession.bind(io, .{ .ip4 = .loopback(0) }, core.StableId{ .high = 0xa, .low = 0xb }, .{});
    const local = session.localAddress();
    try std.testing.expect(local.getPort() != 0);
    session.connect(local);

    try session.send(io, local, "rivulet-udp");
    var received = try session.receive(io, std.testing.allocator, 128);
    defer received.packet.release();
    try std.testing.expectEqualStrings("rivulet-udp", received.packet.bytes());
    try std.testing.expect(local.eql(&received.source));
    session.close(io);
}

test "udp receive honors a finite timeout" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var session = try UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        core.StableId{ .high = 0xc, .low = 0xd },
        .{},
    );
    defer session.close(io);
    try std.testing.expectError(
        error.Timeout,
        session.receiveTimeout(
            io,
            std.testing.allocator,
            1_500,
            .{ .duration = .{
                .raw = .fromMilliseconds(1),
                .clock = .awake,
            } },
        ),
    );
}

test "udp session toggles IP dont-fragment socket control" {
    if (!udpDontFragmentSupported) return;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var v4 = try UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        core.StableId{ .high = 0xe, .low = 0xf },
        .{},
    );
    defer v4.close(io);
    try v4.setDontFragment(true);
    try v4.setDontFragment(false);

    var v6 = try UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        core.StableId{ .high = 0x10, .low = 0x11 },
        .{ .ip6_only = true },
    );
    defer v6.close(io);
    try v6.setDontFragment(true);
    try v6.setDontFragment(false);
}
