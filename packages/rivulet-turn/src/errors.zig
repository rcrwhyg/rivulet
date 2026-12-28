const stun = @import("rivulet_stun");

pub const TurnError = stun.StunError || error{
    InvalidConfig,
    InvalidChannel,
    InvalidLifetime,
    UnsupportedTransport,
    AllocationAlreadyActive,
    AllocationNotActive,
    PermissionMissing,
    ChannelNotBound,
    ChannelAlreadyBound,
    UnknownServer,
    DuplicateTransaction,
    InvalidCredential,
    MissingAttribute,
    UnexpectedMessage,
    OutOfCapacity,
};
