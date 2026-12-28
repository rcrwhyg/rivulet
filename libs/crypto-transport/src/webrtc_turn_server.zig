const std = @import("std");
const turn = @import("rivulet_turn");
const turn_server = turn.server;

pub const TurnServerError = turn_server.TurnServerError;
pub const max_credentials = turn_server.max_credentials;
pub const max_allocations_limit = turn_server.max_allocations_limit;
pub const error_code_bad_request = turn_server.error_code_bad_request;
pub const error_code_unauthorized = turn_server.error_code_unauthorized;
pub const error_code_unknown_attribute = turn_server.error_code_unknown_attribute;
pub const error_code_allocation_mismatch = turn_server.error_code_allocation_mismatch;
pub const error_code_stale_nonce = turn_server.error_code_stale_nonce;
pub const error_code_address_family_not_supported =
    turn_server.error_code_address_family_not_supported;
pub const error_code_unsupported_transport =
    turn_server.error_code_unsupported_transport;
pub const error_code_peer_address_family_mismatch =
    turn_server.error_code_peer_address_family_mismatch;
pub const error_code_allocation_quota_reached =
    turn_server.error_code_allocation_quota_reached;
pub const error_code_insufficient_capacity =
    turn_server.error_code_insufficient_capacity;
pub const Credential = turn_server.Credential;
pub const ClientTransport = turn_server.ClientTransport;
pub const Config = turn_server.Config;
pub const Reservation = turn_server.Reservation;
pub const Allocation = turn_server.Allocation;
pub const ExpiryOutcome = turn_server.ExpiryOutcome;
pub const RelayToPeer = turn_server.RelayToPeer;
pub const RelayToClient = turn_server.RelayToClient;
pub const PeerIcmp = turn_server.PeerIcmp;
pub const ClientOutcome = turn_server.ClientOutcome;
pub const PeerOutcome = turn_server.PeerOutcome;
pub const TurnServer = turn_server.TurnServer;

test "crypto transport re-exports canonical rivulet_turn.server API" {
    try std.testing.expect(turn_server.TurnServer == TurnServer);
    try std.testing.expect(turn_server.Config == Config);
    try std.testing.expect(@TypeOf(TurnServer.init) != void);
}
