//! Sans-I/O TURN protocol package. Wire codecs live in `wire`; the
//! allocation/control state machine lives in `client`. Top-level re-exports
//! preserve the existing API while keeping the wire boundary explicit.

pub const errors = @import("errors.zig");
pub const wire = @import("wire.zig");
pub const client = @import("client.zig");

pub const TurnError = errors.TurnError;

pub const default_lifetime_seconds = wire.default_lifetime_seconds;
pub const maximum_lifetime_seconds = wire.maximum_lifetime_seconds;
pub const permission_lifetime_seconds = wire.permission_lifetime_seconds;
pub const channel_lifetime_seconds = wire.channel_lifetime_seconds;
pub const channel_number_min = wire.channel_number_min;
pub const channel_number_max = wire.channel_number_max;
pub const maximum_channel_data_length = wire.maximum_channel_data_length;
pub const maximum_tcp_frame_length = wire.maximum_tcp_frame_length;
pub const max_username_length = wire.max_username_length;
pub const max_password_length = wire.max_password_length;
pub const max_realm_length = wire.max_realm_length;
pub const max_nonce_length = wire.max_nonce_length;
pub const max_software_length = wire.max_software_length;
pub const max_permissions_limit = wire.max_permissions_limit;
pub const max_channels_limit = wire.max_channels_limit;
pub const max_transactions_limit = wire.max_transactions_limit;
pub const attribute_channel_number = wire.attribute_channel_number;
pub const attribute_lifetime = wire.attribute_lifetime;
pub const attribute_xor_peer_address = wire.attribute_xor_peer_address;
pub const attribute_data = wire.attribute_data;
pub const attribute_xor_relayed_address = wire.attribute_xor_relayed_address;
pub const attribute_requested_address_family = wire.attribute_requested_address_family;
pub const attribute_even_port = wire.attribute_even_port;
pub const attribute_requested_transport = wire.attribute_requested_transport;
pub const attribute_dont_fragment = wire.attribute_dont_fragment;
pub const attribute_reservation_token = wire.attribute_reservation_token;
pub const attribute_additional_address_family = wire.attribute_additional_address_family;
pub const attribute_address_error_code = wire.attribute_address_error_code;
pub const attribute_icmp = wire.attribute_icmp;
pub const Transport = wire.Transport;
pub const AddressErrorCode = wire.AddressErrorCode;
pub const Icmp = wire.Icmp;
pub const TcpFrameKind = wire.TcpFrameKind;
pub const TcpFrameHeader = wire.TcpFrameHeader;
pub const parseTcpFrameHeader = wire.parseTcpFrameHeader;
pub const ChannelData = wire.ChannelData;
pub const encodeChannelNumber = wire.encodeChannelNumber;
pub const parseChannelNumber = wire.parseChannelNumber;
pub const isValidChannel = wire.isValidChannel;
pub const encodeLifetime = wire.encodeLifetime;
pub const parseLifetime = wire.parseLifetime;
pub const encodeRequestedTransport = wire.encodeRequestedTransport;
pub const parseRequestedTransport = wire.parseRequestedTransport;
pub const encodeAddressFamily = wire.encodeAddressFamily;
pub const parseAddressFamily = wire.parseAddressFamily;
pub const encodeAddressErrorCode = wire.encodeAddressErrorCode;
pub const parseAddressErrorCode = wire.parseAddressErrorCode;
pub const encodeIcmp = wire.encodeIcmp;
pub const parseIcmp = wire.parseIcmp;
pub const parseEvenPort = wire.parseEvenPort;
pub const parseReservationToken = wire.parseReservationToken;
pub const parseXorPeerAddress = wire.parseXorPeerAddress;
pub const parseXorRelayedAddress = wire.parseXorRelayedAddress;
pub const encodeChannelData = wire.encodeChannelData;
pub const parseChannelDataExact = wire.parseChannelDataExact;
pub const deriveLongTermCredentialKey = wire.deriveLongTermCredentialKey;
pub const Config = client.Config;
pub const ClientState = client.ClientState;
pub const Allocation = client.Allocation;
pub const Permission = client.Permission;
pub const ChannelBinding = client.ChannelBinding;
pub const AllocationAddressError = client.AllocationAddressError;
pub const ExpiryOutcome = client.ExpiryOutcome;
pub const AllocationOutcome = client.AllocationOutcome;
pub const RefreshOutcome = client.RefreshOutcome;
pub const PermissionOutcome = client.PermissionOutcome;
pub const ChannelOutcome = client.ChannelOutcome;
pub const ChallengeOutcome = client.ChallengeOutcome;
pub const ErrorResponseOutcome = client.ErrorResponseOutcome;
pub const DataOutcome = client.DataOutcome;
pub const ChannelDataOutcome = client.ChannelDataOutcome;
pub const IncomingOutcome = client.IncomingOutcome;
pub const TurnClient = client.TurnClient;

comptime {
    _ = errors;
    _ = wire;
    _ = client;
}
