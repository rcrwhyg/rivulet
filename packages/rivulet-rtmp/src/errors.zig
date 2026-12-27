pub const RtmpError = error{
    Incomplete,
    ProtocolViolation,
    UnsupportedVersion,
    MessageTooLarge,
    StreamTableFull,
    InvalidChunkStreamId,
    InvalidState,
    TrailingData,
};
