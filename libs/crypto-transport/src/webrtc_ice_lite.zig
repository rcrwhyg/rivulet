const std = @import("std");
const ice = @import("rivulet_ice");

pub const IceError = ice.IceError;
pub const max_ufrag = ice.max_ufrag;
pub const max_password = ice.max_password;
pub const max_remote_ufrag = ice.max_remote_ufrag;
pub const max_pairs = ice.max_pairs;
pub const max_transactions = ice.max_transactions;
pub const PairState = ice.PairState;
pub const Pair = ice.Pair;
pub const BindingKind = ice.BindingKind;
pub const BindingOutcome = ice.BindingOutcome;
pub const Config = ice.Config;
pub const IceLiteSession = ice.IceLiteSession;

test "crypto transport re-exports canonical rivulet_ice API" {
    try std.testing.expect(ice.Config == Config);
    try std.testing.expect(ice.IceLiteSession == IceLiteSession);
    try std.testing.expect(@TypeOf(IceLiteSession.init) != void);
}
