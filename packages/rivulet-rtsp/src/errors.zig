pub const RtspError = error{
    Incomplete,
    ProtocolViolation,
    HeaderTooLarge,
    TooManyHeaders,
    BodyTooLarge,
    UnsupportedVersion,
    UnsupportedMethod,
    MissingCSeq,
    InvalidCSeq,
    TrailingData,
};
