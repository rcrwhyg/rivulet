const std = @import("std");

pub const NetError = error{
    Closed,
    Cancelled,
    QueueFull,
    QueueEmpty,
    WouldBlock,
    Timeout,
    InvalidPacket,
    UnsupportedTransport,
} || std.mem.Allocator.Error;
