const std = @import("std");
const core = @import("rivulet-core");

pub const version = "0.1.0-phase1";
pub const NetError = @import("errors.zig").NetError;
pub const BufferPool = @import("buffer.zig").BufferPool;
pub const Packet = @import("buffer.zig").Packet;
pub const RefCountBuffer = @import("buffer.zig").RefCountBuffer;
pub const BackpressurePolicy = @import("loop.zig").BackpressurePolicy;
pub const Deadline = @import("loop.zig").Deadline;
pub const Loop = @import("loop.zig").Loop;
pub const Nanoseconds = @import("loop.zig").Nanoseconds;
pub const Timer = @import("loop.zig").Timer;
pub const TimerCallback = @import("loop.zig").TimerCallback;
pub const TimerSet = @import("loop.zig").TimerSet;
pub const MockLoop = @import("mock_loop.zig").MockLoop;
pub const PacketQueue = @import("queue.zig").PacketQueue;
pub const Address = @import("socket.zig").Address;
pub const BindOptions = @import("socket.zig").BindOptions;
pub const DontFragmentError = @import("socket.zig").DontFragmentError;
pub const ListenOptions = @import("socket.zig").ListenOptions;
pub const ReceivedPacket = @import("socket.zig").ReceivedPacket;
pub const TcpListener = @import("socket.zig").TcpListener;
pub const TcpSession = @import("socket.zig").TcpSession;
pub const TcpState = @import("socket.zig").TcpState;
pub const UdpSession = @import("socket.zig").UdpSession;
pub const UdpState = @import("socket.zig").UdpState;
pub const udp_dont_fragment_supported = @import("socket.zig").udpDontFragmentSupported;

test "net module version follows core phase policy" {
    try std.testing.expectEqualStrings(core.version, version);
}

comptime {
    _ = NetError;
    _ = BufferPool;
    _ = Packet;
    _ = RefCountBuffer;
    _ = BackpressurePolicy;
    _ = Deadline;
    _ = Loop;
    _ = Nanoseconds;
    _ = Timer;
    _ = TimerCallback;
    _ = TimerSet;
    _ = MockLoop;
    _ = PacketQueue;
    _ = Address;
    _ = BindOptions;
    _ = DontFragmentError;
    _ = ListenOptions;
    _ = ReceivedPacket;
    _ = TcpListener;
    _ = TcpSession;
    _ = TcpState;
    _ = UdpSession;
    _ = UdpState;
    _ = udp_dont_fragment_supported;
}
