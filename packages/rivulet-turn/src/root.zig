//! Sans-I/O TURN protocol package. Protocol attributes live in
//! `attributes`, stream framing in `framing`, client control in `client`,
//! and server allocation policy in `server`. Top-level re-exports preserve
//! the existing client API.

pub const errors = @import("errors.zig");
pub const attributes = @import("attributes.zig");
pub const framing = @import("framing.zig");
pub const client = @import("client.zig");
pub const server = @import("server.zig");

pub const TurnError = errors.TurnError;

pub const default_lifetime_seconds = attributes.default_lifetime_seconds;
pub const maximum_lifetime_seconds = attributes.maximum_lifetime_seconds;
pub const permission_lifetime_seconds = attributes.permission_lifetime_seconds;
pub const channel_lifetime_seconds = attributes.channel_lifetime_seconds;
pub const channel_number_min = attributes.channel_number_min;
pub const channel_number_max = attributes.channel_number_max;
pub const maximum_channel_data_length = attributes.maximum_channel_data_length;
pub const maximum_tcp_frame_length = attributes.maximum_tcp_frame_length;
pub const max_username_length = attributes.max_username_length;
pub const max_password_length = attributes.max_password_length;
pub const max_realm_length = attributes.max_realm_length;
pub const max_nonce_length = attributes.max_nonce_length;
pub const max_software_length = attributes.max_software_length;
pub const max_permissions_limit = attributes.max_permissions_limit;
pub const max_channels_limit = attributes.max_channels_limit;
pub const max_transactions_limit = attributes.max_transactions_limit;
pub const attribute_channel_number = attributes.attribute_channel_number;
pub const attribute_lifetime = attributes.attribute_lifetime;
pub const attribute_xor_peer_address = attributes.attribute_xor_peer_address;
pub const attribute_data = attributes.attribute_data;
pub const attribute_xor_relayed_address = attributes.attribute_xor_relayed_address;
pub const attribute_requested_address_family = attributes.attribute_requested_address_family;
pub const attribute_even_port = attributes.attribute_even_port;
pub const attribute_requested_transport = attributes.attribute_requested_transport;
pub const attribute_dont_fragment = attributes.attribute_dont_fragment;
pub const attribute_reservation_token = attributes.attribute_reservation_token;
pub const attribute_additional_address_family = attributes.attribute_additional_address_family;
pub const attribute_address_error_code = attributes.attribute_address_error_code;
pub const attribute_icmp = attributes.attribute_icmp;
pub const Transport = attributes.Transport;
pub const AddressErrorCode = attributes.AddressErrorCode;
pub const Icmp = attributes.Icmp;
pub const TcpFrameKind = framing.TcpFrameKind;
pub const TcpFrameHeader = framing.TcpFrameHeader;
pub const parseTcpFrameHeader = framing.parseTcpFrameHeader;
pub const ChannelData = framing.ChannelData;
pub const encodeChannelNumber = attributes.encodeChannelNumber;
pub const parseChannelNumber = attributes.parseChannelNumber;
pub const isValidChannel = attributes.isValidChannel;
pub const encodeLifetime = attributes.encodeLifetime;
pub const parseLifetime = attributes.parseLifetime;
pub const encodeRequestedTransport = attributes.encodeRequestedTransport;
pub const parseRequestedTransport = attributes.parseRequestedTransport;
pub const encodeAddressFamily = attributes.encodeAddressFamily;
pub const parseAddressFamily = attributes.parseAddressFamily;
pub const encodeAddressErrorCode = attributes.encodeAddressErrorCode;
pub const parseAddressErrorCode = attributes.parseAddressErrorCode;
pub const encodeIcmp = attributes.encodeIcmp;
pub const parseIcmp = attributes.parseIcmp;
pub const parseEvenPort = attributes.parseEvenPort;
pub const parseReservationToken = attributes.parseReservationToken;
pub const parseXorPeerAddress = attributes.parseXorPeerAddress;
pub const parseXorRelayedAddress = attributes.parseXorRelayedAddress;
pub const encodeChannelData = framing.encodeChannelData;
pub const parseChannelDataExact = framing.parseChannelDataExact;
pub const deriveLongTermCredentialKey = attributes.deriveLongTermCredentialKey;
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
    _ = attributes;
    _ = framing;
    _ = client;
    _ = server;
}
