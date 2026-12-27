const std = @import("std");
const ice = @import("rivulet_ice");
const stun = @import("rivulet_stun");

fn makeTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[11] = value +% 1;
    return transaction;
}

fn buildBindingRequest(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    use_candidate: bool,
    role_attribute: ?u16,
    password: []const u8,
) (stun.StunError || std.mem.Allocator.Error)![]u8 {
    return buildBindingRequestWithUsername(
        allocator,
        transaction_id,
        "local:remote",
        use_candidate,
        role_attribute,
        password,
    );
}

fn buildBindingRequestWithUsername(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    username: []const u8,
    use_candidate: bool,
    role_attribute: ?u16,
    password: []const u8,
) (stun.StunError || std.mem.Allocator.Error)![]u8 {
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction_id);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, username);
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1_234_567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    if (role_attribute) |attribute_type| {
        var tie_breaker: [8]u8 = undefined;
        std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
        try builder.addAttribute(attribute_type, &tie_breaker);
    }
    if (use_candidate) try builder.addAttribute(stun.attribute_use_candidate, &.{});
    try builder.addText(stun.attribute_software, "Browser");
    try builder.addMessageIntegrity(password);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildBindingRequestWithAttributes(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    priority_length: ?usize,
    controlling_length: ?usize,
    controlled_length: ?usize,
    use_candidate: ?[]const u8,
    password: []const u8,
) (stun.StunError || std.mem.Allocator.Error)![]u8 {
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction_id);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local:remote");
    if (priority_length) |length| {
        var priority: [4]u8 = @splat(0);
        try builder.addAttribute(stun.attribute_priority, priority[0..length]);
    }
    if (controlling_length) |length| {
        var tie_breaker: [8]u8 = @splat(0);
        try builder.addAttribute(stun.attribute_ice_controlling, tie_breaker[0..length]);
    }
    if (controlled_length) |length| {
        var tie_breaker: [8]u8 = @splat(0);
        try builder.addAttribute(stun.attribute_ice_controlled, tie_breaker[0..length]);
    }
    if (use_candidate) |value| {
        try builder.addAttribute(stun.attribute_use_candidate, value);
    }
    try builder.addMessageIntegrity(password);
    try builder.addFingerprint();
    return builder.finish();
}

const ExtraAttribute = struct {
    kind: u16,
    value: []const u8,
};

fn buildBindingRequestWithExtras(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    extras: []const ExtraAttribute,
    password: []const u8,
) (stun.StunError || std.mem.Allocator.Error)![]u8 {
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction_id);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local:remote");
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1_234_567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
    try builder.addAttribute(stun.attribute_ice_controlling, &tie_breaker);
    for (extras) |extra| {
        try builder.addAttribute(extra.kind, extra.value);
    }
    try builder.addText(stun.attribute_software, "Browser");
    try builder.addMessageIntegrity(password);
    try builder.addFingerprint();
    return builder.finish();
}

const test_config = ice.Config{
    .local_ufrag = "local",
    .local_password = "ice-password",
    .software = "Rivulet",
};

test "ICE-lite accepts binding check and nominates candidate pair" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 50_000,
    };
    const first = try buildBindingRequest(
        allocator,
        makeTransaction(1),
        false,
        stun.attribute_ice_controlling,
        test_config.local_password,
    );
    defer allocator.free(first);
    var first_outcome = try session.handleBindingRequest(first, source);
    defer first_outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, first_outcome.kind);
    try std.testing.expectEqual(@as(?usize, 0), first_outcome.pair_index);
    try std.testing.expect(!first_outcome.nominated);
    const pair = session.pair(0).?;
    try std.testing.expectEqual(ice.PairState.succeeded, pair.state);
    try std.testing.expectEqualStrings("remote", pair.remote_ufrag);
    try std.testing.expectEqual(@as(u32, 1), pair.checks);

    const response = try stun.parseExact(first_outcome.wire);
    try std.testing.expectEqual(stun.MessageClass.success_response, response.class);
    const mapped = try stun.parseXorMappedAddress(
        (try response.find(stun.attribute_xor_mapped_address)).?.value,
        response.transaction_id,
    );
    try std.testing.expectEqual(source.port, mapped.port);
    try std.testing.expect(source.address == .ipv4);
    try std.testing.expectEqual(source.port, mapped.port);
    try response.validateMessageIntegrity(test_config.local_password);
    try response.validateFingerprint();

    const second = try buildBindingRequest(
        allocator,
        makeTransaction(2),
        true,
        stun.attribute_ice_controlling,
        test_config.local_password,
    );
    defer allocator.free(second);
    var nomination = try session.handleBindingRequest(second, source);
    defer nomination.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, nomination.kind);
    try std.testing.expect(nomination.nominated);
    try std.testing.expectEqual(@as(?usize, 0), session.nominatedPair());
    try std.testing.expectEqual(@as(u32, 2), session.pair(0).?.checks);
}

test "ICE-lite accepts browser ufrags containing plus and slash" {
    const allocator = std.testing.allocator;
    var config = test_config;
    config.local_ufrag = "local+ufrag/name";
    var session = try ice.IceLiteSession.init(allocator, config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
        .port = 50_001,
    };
    const wire = try buildBindingRequestWithUsername(
        allocator,
        makeTransaction(3),
        "local+ufrag/name:remote+ufrag/name",
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(wire);
    var outcome = try session.handleBindingRequest(wire, source);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, outcome.kind);
    try std.testing.expect(outcome.nominated);
    try std.testing.expectEqualStrings("remote+ufrag/name", session.pair(0).?.remote_ufrag);
}

test "ICE-lite binds transaction replay to the source endpoint" {
    const allocator = std.testing.allocator;
    var config = test_config;
    config.consent_timeout_us = 1_000_000;
    var session = try ice.IceLiteSession.init(allocator, config);
    defer session.deinit();
    const first_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 30 } },
        .port = 51_000,
    };
    const second_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 30 } },
        .port = 51_001,
    };

    const first_request = try buildBindingRequest(
        allocator,
        makeTransaction(60),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(first_request);
    var first = try session.handleBindingRequestAt(first_request, first_source, 0);
    defer first.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, first.kind);
    try std.testing.expect(first.nominated);
    try std.testing.expectEqual(@as(?usize, 0), first.pair_index);

    const second_request = try buildBindingRequest(
        allocator,
        makeTransaction(61),
        false,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(second_request);
    var second = try session.handleBindingRequestAt(second_request, second_source, 1_000);
    defer second.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, second.kind);
    try std.testing.expectEqual(@as(?usize, 1), second.pair_index);

    try std.testing.expectError(
        error.InvalidTransaction,
        session.handleBindingRequestAt(first_request, second_source, 2_000),
    );
    try std.testing.expectEqual(@as(u32, 1), session.pair(0).?.checks);
    try std.testing.expectEqual(@as(u32, 1), session.pair(1).?.checks);
    try std.testing.expectEqual(@as(?usize, 0), session.nominatedPair());
    try std.testing.expectEqual(@as(?u64, 1_000_000), session.consentExpiresAtUs());

    var replay = try session.handleBindingRequestAt(first_request, first_source, 2_000);
    defer replay.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, replay.kind);
    try std.testing.expectEqual(@as(?usize, 0), replay.pair_index);
    try std.testing.expect(replay.nominated);
    try std.testing.expectEqual(@as(u32, 1), session.pair(0).?.checks);
    try std.testing.expectEqual(@as(?u64, 1_000_000), session.consentExpiresAtUs());
}

test "ICE-lite enforces password, role conflict and bounded checks" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
        .port = 50_001,
    };
    const bad_password = try buildBindingRequest(
        allocator,
        makeTransaction(3),
        false,
        stun.attribute_ice_controlling,
        "wrong-password",
    );
    defer allocator.free(bad_password);
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        session.handleBindingRequest(bad_password, source),
    );

    const conflict = try buildBindingRequest(
        allocator,
        makeTransaction(4),
        false,
        stun.attribute_ice_controlled,
        test_config.local_password,
    );
    defer allocator.free(conflict);
    var outcome = try session.handleBindingRequest(conflict, source);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.role_conflict, outcome.kind);
    const response = try stun.parseExact(outcome.wire);
    try std.testing.expectEqual(stun.MessageClass.error_response, response.class);
    try std.testing.expectEqual(@as(u16, 487), try parseErrorCode(&response));

    const valid = try buildBindingRequest(
        allocator,
        makeTransaction(5),
        false,
        stun.attribute_ice_controlling,
        test_config.local_password,
    );
    defer allocator.free(valid);
    var accepted = try session.handleBindingRequest(valid, source);
    defer accepted.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), session.pair(0).?.checks);
}

test "ICE-lite rejects malformed Binding attribute sets" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 13 } },
        .port = 50_003,
    };
    const Case = struct {
        priority: ?usize,
        controlling: ?usize,
        controlled: ?usize,
        use_candidate: ?[]const u8 = null,
    };
    const cases = [_]Case{
        .{ .priority = null, .controlling = 8, .controlled = null },
        .{ .priority = 4, .controlling = null, .controlled = null },
        .{ .priority = 4, .controlling = 8, .controlled = 8 },
        .{ .priority = 4, .controlling = 7, .controlled = null },
        .{ .priority = 4, .controlling = null, .controlled = 7 },
        .{ .priority = 3, .controlling = 8, .controlled = null },
        .{
            .priority = 4,
            .controlling = 8,
            .controlled = null,
            .use_candidate = &[_]u8{1},
        },
    };
    for (cases, 0..) |case, index| {
        const wire = try buildBindingRequestWithAttributes(
            allocator,
            makeTransaction(@intCast(40 + index)),
            case.priority,
            case.controlling,
            case.controlled,
            case.use_candidate,
            test_config.local_password,
        );
        defer allocator.free(wire);
        try std.testing.expectError(
            error.InvalidAttribute,
            session.handleBindingRequest(wire, source),
        );
    }

    const conflict = try buildBindingRequestWithAttributes(
        allocator,
        makeTransaction(50),
        4,
        null,
        8,
        null,
        test_config.local_password,
    );
    defer allocator.free(conflict);
    var outcome = try session.handleBindingRequest(conflict, source);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.role_conflict, outcome.kind);
}

test "ICE-lite rejects duplicate singular Binding attributes" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 14 } },
        .port = 50_004,
    };
    var priority: [4]u8 = @splat(0);
    var tie_breaker: [8]u8 = @splat(0);
    const cases = [_][]const ExtraAttribute{
        &[_]ExtraAttribute{
            .{ .kind = stun.attribute_username, .value = "local:remote" },
        },
        &[_]ExtraAttribute{
            .{ .kind = stun.attribute_priority, .value = &priority },
        },
        &[_]ExtraAttribute{
            .{ .kind = stun.attribute_ice_controlling, .value = &tie_breaker },
        },
        &[_]ExtraAttribute{
            .{ .kind = stun.attribute_use_candidate, .value = &.{} },
            .{ .kind = stun.attribute_use_candidate, .value = &.{} },
        },
        &[_]ExtraAttribute{
            .{
                .kind = stun.attribute_xor_mapped_address,
                .value = &.{ 0, 1, 0, 0, 0, 0, 0, 0 },
            },
        },
    };
    for (cases, 0..) |extras, index| {
        const wire = try buildBindingRequestWithExtras(
            allocator,
            makeTransaction(@intCast(60 + index)),
            extras,
            test_config.local_password,
        );
        defer allocator.free(wire);
        try std.testing.expectError(
            error.InvalidAttribute,
            session.handleBindingRequest(wire, source),
        );
    }
    try std.testing.expectEqual(@as(usize, 0), session.pairs.items.len);
    try std.testing.expectEqual(@as(usize, 0), session.transactions.items.len);
}

test "ICE-lite returns 420 for unknown comprehension-required attributes" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 15 } },
        .port = 50_005,
    };
    const extras = [_]ExtraAttribute{
        .{ .kind = 0x0033, .value = &.{ 0x01, 0x02 } },
        .{ .kind = 0x0026, .value = &.{} },
        .{ .kind = 0x0033, .value = &.{0x03} },
    };

    const unauthenticated = try buildBindingRequestWithExtras(
        allocator,
        makeTransaction(70),
        &extras,
        "wrong-password",
    );
    defer allocator.free(unauthenticated);
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        session.handleBindingRequest(unauthenticated, source),
    );

    const wire = try buildBindingRequestWithExtras(
        allocator,
        makeTransaction(71),
        &extras,
        test_config.local_password,
    );
    defer allocator.free(wire);
    var outcome = try session.handleBindingRequestAt(wire, source, 100);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.unknown_attributes, outcome.kind);
    try std.testing.expectEqual(@as(?usize, null), outcome.pair_index);
    try std.testing.expect(!outcome.nominated);
    const response = try stun.parseExact(outcome.wire);
    try std.testing.expectEqual(stun.MessageClass.error_response, response.class);
    try std.testing.expectEqual(@as(u16, 420), try parseErrorCode(&response));
    const unknown = (try response.find(stun.attribute_unknown_attributes)).?;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x33, 0x00, 0x26 },
        unknown.value,
    );
    try response.validateFingerprint();
    try std.testing.expectEqual(@as(usize, 0), session.pairs.items.len);
    try std.testing.expectEqual(@as(usize, 0), session.transactions.items.len);
}

test "ICE-lite ignores unknown comprehension-optional attributes" {
    const allocator = std.testing.allocator;
    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 16 } },
        .port = 50_006,
    };
    const extras = [_]ExtraAttribute{
        .{ .kind = 0x802F, .value = &.{ 0x01, 0x02, 0x03 } },
    };
    const wire = try buildBindingRequestWithExtras(
        allocator,
        makeTransaction(72),
        &extras,
        test_config.local_password,
    );
    defer allocator.free(wire);
    var outcome = try session.handleBindingRequest(wire, source);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, outcome.kind);
    try std.testing.expectEqual(@as(usize, 1), session.pairs.items.len);
}

test "ICE-lite tracks and expires nominated pair consent freshness" {
    const allocator = std.testing.allocator;
    var invalid_config = test_config;
    invalid_config.consent_timeout_us = 999_999;
    try std.testing.expectError(
        error.InvalidConfig,
        ice.IceLiteSession.init(allocator, invalid_config),
    );

    var config = test_config;
    config.consent_timeout_us = 1_000_000;
    var session = try ice.IceLiteSession.init(allocator, config);
    defer session.deinit();
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 12 } },
        .port = 50_002,
    };

    const first = try buildBindingRequest(
        allocator,
        makeTransaction(20),
        false,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(first);
    var first_outcome = try session.handleBindingRequestAt(first, source, 1_000);
    defer first_outcome.deinit(allocator);
    try std.testing.expect(!first_outcome.nominated);
    try std.testing.expectEqual(@as(?u64, null), session.consentExpiresAtUs());

    const second = try buildBindingRequest(
        allocator,
        makeTransaction(21),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(second);
    var second_outcome = try session.handleBindingRequestAt(second, source, 2_000);
    defer second_outcome.deinit(allocator);
    try std.testing.expect(second_outcome.nominated);
    try std.testing.expectEqual(@as(?u64, 1_002_000), session.consentExpiresAtUs());
    try std.testing.expect(!session.consentExpiredAt(1_001_999));
    try std.testing.expect(session.consentExpiredAt(1_002_000));

    const refresh = try buildBindingRequest(
        allocator,
        makeTransaction(22),
        false,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(refresh);
    var refresh_outcome = try session.handleBindingRequestAt(refresh, source, 1_001_500);
    defer refresh_outcome.deinit(allocator);
    try std.testing.expect(!refresh_outcome.nominated);
    try std.testing.expectEqual(@as(?u64, 2_001_500), session.consentExpiresAtUs());
    try std.testing.expect(!session.expireConsent(2_001_499));
    try std.testing.expect(session.nominatedPair() != null);
    try std.testing.expect(session.expireConsent(2_001_500));
    try std.testing.expectEqual(@as(?usize, null), session.nominatedPair());
    try std.testing.expectEqual(@as(?u64, null), session.consentExpiresAtUs());
    try std.testing.expectEqual(ice.PairState.failed, session.pair(0).?.state);
}

test "ICE-lite switches a single active nomination between candidate pairs" {
    const allocator = std.testing.allocator;
    var config = test_config;
    config.consent_timeout_us = 1_000_000;
    var session = try ice.IceLiteSession.init(allocator, config);
    defer session.deinit();
    const first_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 20 } },
        .port = 50_010,
    };
    const second_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 20 } },
        .port = 50_011,
    };

    const first_request = try buildBindingRequest(
        allocator,
        makeTransaction(30),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(first_request);
    var first = try session.handleBindingRequestAt(first_request, first_source, 0);
    defer first.deinit(allocator);
    try std.testing.expect(first.nominated);
    try std.testing.expectEqual(@as(?usize, 0), session.nominatedPair());
    try std.testing.expectEqual(@as(?usize, 0), session.accepted_pair_index);
    try std.testing.expectEqual(@as(?u64, 1_000_000), session.consentExpiresAtUs());

    const second_request = try buildBindingRequest(
        allocator,
        makeTransaction(31),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(second_request);
    var second = try session.handleBindingRequestAt(second_request, second_source, 1_000);
    defer second.deinit(allocator);
    try std.testing.expect(second.nominated);
    try std.testing.expectEqual(@as(?usize, 1), session.nominatedPair());
    try std.testing.expectEqual(@as(?usize, 1), session.accepted_pair_index);
    try std.testing.expect(!session.pair(0).?.nominated);
    try std.testing.expectEqual(@as(?u64, null), session.pair(0).?.consent_expires_at_us);
    try std.testing.expectEqual(@as(?u64, 1_001_000), session.consentExpiresAtUs());

    const switch_back_request = try buildBindingRequest(
        allocator,
        makeTransaction(32),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(switch_back_request);
    var switch_back = try session.handleBindingRequestAt(
        switch_back_request,
        first_source,
        2_000,
    );
    defer switch_back.deinit(allocator);
    try std.testing.expect(switch_back.nominated);
    try std.testing.expectEqual(@as(?usize, 0), session.nominatedPair());
    try std.testing.expectEqual(@as(?usize, 0), session.accepted_pair_index);
    try std.testing.expect(!session.pair(1).?.nominated);
    try std.testing.expectEqual(@as(?u64, null), session.pair(1).?.consent_expires_at_us);
    try std.testing.expectEqual(@as(?u64, 1_002_000), session.consentExpiresAtUs());
    try std.testing.expect(session.expireConsent(1_002_000));
    try std.testing.expectEqual(@as(?usize, null), session.nominatedPair());
    try std.testing.expectEqual(@as(?usize, null), session.accepted_pair_index);

    const re_nominate_request = try buildBindingRequest(
        allocator,
        makeTransaction(33),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(re_nominate_request);
    var re_nominate = try session.handleBindingRequestAt(
        re_nominate_request,
        second_source,
        3_000,
    );
    defer re_nominate.deinit(allocator);
    try std.testing.expect(re_nominate.nominated);
    try std.testing.expectEqual(@as(?usize, 1), session.nominatedPair());
    try std.testing.expectEqual(@as(?usize, 1), session.accepted_pair_index);
    try std.testing.expectEqual(@as(?u64, 1_003_000), session.consentExpiresAtUs());
}

test "ICE-lite reclaims failed pairs when the candidate table is full" {
    const allocator = std.testing.allocator;
    var config = test_config;
    config.consent_timeout_us = 1_000_000;
    var session = try ice.IceLiteSession.init(allocator, config);
    defer session.deinit();

    var index: usize = 0;
    while (index < ice.max_pairs) : (index += 1) {
        const request = try buildBindingRequest(
            allocator,
            makeTransaction(@intCast(index + 1)),
            index == 0,
            stun.attribute_ice_controlling,
            config.local_password,
        );
        defer allocator.free(request);
        const source = stun.Endpoint{
            .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
            .port = 50_000 + @as(u16, @intCast(index)),
        };
        var outcome = try session.handleBindingRequestAt(request, source, 0);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(index == 0, outcome.nominated);
    }
    try std.testing.expectEqual(@as(usize, ice.max_pairs), session.pairs.items.len);
    try std.testing.expectEqual(@as(?usize, 0), session.nominatedPair());

    const replacement_request = try buildBindingRequest(
        allocator,
        makeTransaction(200),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(replacement_request);
    const replacement_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 60_000,
    };
    try std.testing.expectError(
        error.TooManyPairs,
        session.handleBindingRequestAt(replacement_request, replacement_source, 999_999),
    );

    var replacement = try session.handleBindingRequestAt(
        replacement_request,
        replacement_source,
        1_000_000,
    );
    defer replacement.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, replacement.kind);
    try std.testing.expect(replacement.nominated);
    try std.testing.expectEqual(@as(usize, ice.max_pairs), session.pairs.items.len);
    try std.testing.expectEqual(@as(?usize, ice.max_pairs - 1), session.nominatedPair());
    try std.testing.expectEqual(@as(?u64, 2_000_000), session.consentExpiresAtUs());
    try std.testing.expectEqual(
        @as(u16, 60_000),
        session.pair(ice.max_pairs - 1).?.endpoint.port,
    );

    const stale_replay = try buildBindingRequest(
        allocator,
        makeTransaction(1),
        true,
        stun.attribute_ice_controlling,
        config.local_password,
    );
    defer allocator.free(stale_replay);
    try std.testing.expectError(
        error.InvalidTransaction,
        session.handleBindingRequestAt(stale_replay, replacement_source, 1_000_000),
    );
    const reclaimed_source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 50_000,
    };
    try std.testing.expectError(
        error.UnknownPeer,
        session.handleBindingRequestAt(stale_replay, reclaimed_source, 1_000_000),
    );
    try std.testing.expectEqual(@as(usize, ice.max_pairs), session.pairs.items.len);
    try std.testing.expectEqual(@as(?usize, ice.max_pairs - 1), session.nominatedPair());
}

fn parseErrorCode(message: *const stun.Message) stun.StunError!u16 {
    const attribute = (try message.find(stun.attribute_error_code)) orelse
        return error.InvalidAttribute;
    if (attribute.value.len < 4) return error.InvalidAttribute;
    return @as(u16, attribute.value[2]) * 100 + attribute.value[3];
}

test "rivulet_ice rejects truncated and mutated Binding requests" {
    const allocator = std.testing.allocator;
    const source = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 40 } },
        .port = 50_040,
    };
    const request = try buildBindingRequest(
        allocator,
        makeTransaction(200),
        true,
        stun.attribute_ice_controlling,
        test_config.local_password,
    );
    defer allocator.free(request);

    var session = try ice.IceLiteSession.init(allocator, test_config);
    defer session.deinit();
    var saw_full_request = false;
    var prefix_index: usize = 0;
    while (prefix_index <= request.len) : (prefix_index += 1) {
        if (session.handleBindingRequest(request[0..prefix_index], source)) |value| {
            var outcome = value;
            outcome.deinit(allocator);
            if (prefix_index == request.len) saw_full_request = true;
        } else |_| {}
    }
    try std.testing.expect(saw_full_request);

    const mutated = try allocator.dupe(u8, request);
    defer allocator.free(mutated);
    var index: usize = 0;
    while (index < mutated.len) : (index += 1) {
        mutated[index] ^= 0xFF;
        _ = stun.parseExact(mutated) catch {};
        mutated[index] ^= 0xFF;
    }
}
