const std = @import("std");
const sip = @import("rivulet_sip");

const RequestParts = struct {
    method: []const u8,
    request_uri: []const u8,
    branch: []const u8,
    cseq: u32,
    call_id: []const u8 = "call-1@pc33.example.com",
    from: []const u8 = "<sip:alice@example.com>;tag=1928301774",
    to: []const u8 = "<sip:bob@example.com>",
    extra_headers: []const sip.message.Header = &.{},
    content_type: ?[]const u8 = null,
    body: []const u8 = "",
};

const ResponseParts = struct {
    status: u16,
    branch: []const u8,
    cseq: u32,
    cseq_method: []const u8,
    call_id: []const u8 = "call-1@pc33.example.com",
    from: []const u8 = "<sip:alice@example.com>;tag=1928301774",
    to: []const u8 = "<sip:bob@example.com>;tag=server-tag",
    extra_headers: []const sip.message.Header = &.{},
    content_type: ?[]const u8 = null,
    body: []const u8 = "",
};

fn buildRequest(
    allocator: std.mem.Allocator,
    parts: RequestParts,
) !sip.message.Request {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/UDP pc33.example.com;branch={s}",
        .{parts.branch},
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} {s}",
        .{ parts.cseq, parts.method },
    );
    var headers: [16]sip.message.Header = undefined;
    var count: usize = 0;
    headers[count] = .{ .name = "Via", .value = via };
    count += 1;
    headers[count] = .{ .name = "Max-Forwards", .value = "70" };
    count += 1;
    headers[count] = .{ .name = "To", .value = parts.to };
    count += 1;
    headers[count] = .{ .name = "From", .value = parts.from };
    count += 1;
    headers[count] = .{ .name = "Call-ID", .value = parts.call_id };
    count += 1;
    headers[count] = .{ .name = "CSeq", .value = cseq };
    count += 1;
    for (parts.extra_headers) |header| {
        headers[count] = header;
        count += 1;
    }
    if (parts.content_type) |content_type| {
        headers[count] = .{ .name = "Content-Type", .value = content_type };
        count += 1;
    }
    const wire = try sip.message.renderRequest(allocator, .{
        .method = parts.method,
        .request_uri = parts.request_uri,
        .headers = headers[0..count],
        .body = parts.body,
    });
    errdefer allocator.free(wire);
    const request = try sip.message.parseRequest(allocator, wire, .{});
    allocator.free(wire);
    return request;
}

fn buildResponse(
    allocator: std.mem.Allocator,
    parts: ResponseParts,
) !sip.message.Response {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/UDP pc33.example.com;branch={s}",
        .{parts.branch},
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} {s}",
        .{ parts.cseq, parts.cseq_method },
    );
    var headers: [16]sip.message.Header = undefined;
    var count: usize = 0;
    headers[count] = .{ .name = "Via", .value = via };
    count += 1;
    headers[count] = .{ .name = "To", .value = parts.to };
    count += 1;
    headers[count] = .{ .name = "From", .value = parts.from };
    count += 1;
    headers[count] = .{ .name = "Call-ID", .value = parts.call_id };
    count += 1;
    headers[count] = .{ .name = "CSeq", .value = cseq };
    count += 1;
    for (parts.extra_headers) |header| {
        headers[count] = header;
        count += 1;
    }
    if (parts.content_type) |content_type| {
        headers[count] = .{ .name = "Content-Type", .value = content_type };
        count += 1;
    }
    const wire = try sip.message.renderResponse(allocator, .{
        .status = parts.status,
        .reason = sip.message.reasonPhrase(parts.status),
        .headers = headers[0..count],
        .body = parts.body,
    });
    errdefer allocator.free(wire);
    const response = try sip.message.parseResponse(allocator, wire, .{});
    allocator.free(wire);
    return response;
}

test "rivulet_sip REGISTER retries a 401 Digest challenge" {
    const allocator = std.testing.allocator;
    const challenge_header = try sip.digest.renderChallenge(allocator, .{
        .realm = "rivulet.example",
        .nonce = "nonce-1",
        .opaque_value = "opaque-1",
        .algorithm = .sha256,
        .qop = .{ .offered = true, .auth = true },
    });
    defer allocator.free(challenge_header);

    var register = try buildRequest(allocator, .{
        .method = "REGISTER",
        .request_uri = "sip:registrar.example.com",
        .branch = "z9hG4bKreg1",
        .cseq = 1,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "<sip:alice@pc33.example.com>" },
            .{ .name = "Expires", .value = "3600" },
        },
    });
    defer register.deinit(allocator);
    try register.validate();
    var first_tx = try sip.transaction.ClientTransaction.start(&register, .{}, 0);

    var unauthorized = try buildResponse(allocator, .{
        .status = 401,
        .branch = "z9hG4bKreg1",
        .cseq = 1,
        .cseq_method = "REGISTER",
        .to = "<sip:alice@example.com>;tag=server-tag",
        .extra_headers = &.{
            .{ .name = "WWW-Authenticate", .value = challenge_header },
        },
    });
    defer unauthorized.deinit(allocator);
    try unauthorized.validate();
    try std.testing.expectEqual(
        sip.transaction.ClientAction.deliver_final,
        try first_tx.handleResponse(&unauthorized, 1_000),
    );

    var parsed_challenge = try sip.digest.parseChallenge(
        allocator,
        unauthorized.header("WWW-Authenticate").?,
    );
    defer parsed_challenge.deinit();
    const authorization = try sip.digest.renderAuthorization(
        allocator,
        &parsed_challenge.challenge,
        .{
            .username = "alice",
            .password = "secret",
            .method = "REGISTER",
            .uri = "sip:registrar.example.com",
            .nonce_count = 1,
            .cnonce = "client-nonce-1",
        },
    );
    defer allocator.free(authorization);

    var retry = try buildRequest(allocator, .{
        .method = "REGISTER",
        .request_uri = "sip:registrar.example.com",
        .branch = "z9hG4bKreg2",
        .cseq = 2,
        .to = "<sip:alice@example.com>",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "<sip:alice@pc33.example.com>" },
            .{ .name = "Expires", .value = "3600" },
            .{ .name = "Authorization", .value = authorization },
        },
    });
    defer retry.deinit(allocator);
    try retry.validate();
    _ = try sip.transaction.ClientTransaction.start(&retry, .{}, 2_000);

    var credentials = try sip.digest.parseCredentials(
        allocator,
        retry.header("Authorization").?,
    );
    defer credentials.deinit();
    try std.testing.expect(try sip.digest.verifyCredentials(
        &credentials.credentials,
        &parsed_challenge.challenge,
        "alice",
        "secret",
        "REGISTER",
        "",
    ));
    try std.testing.expect(!try sip.digest.verifyCredentials(
        &credentials.credentials,
        &parsed_challenge.challenge,
        "alice",
        "wrong-secret",
        "REGISTER",
        "",
    ));
}

test "rivulet_sip INVITE handles provisional, non-2xx ACK and 2xx dialog flow" {
    const allocator = std.testing.allocator;
    var invite = try buildRequest(allocator, .{
        .method = "INVITE",
        .request_uri = "sip:bob@example.com",
        .branch = "z9hG4bKinvite1",
        .cseq = 10,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "<sip:alice@pc33.example.com>" },
        },
        .content_type = "application/sdp",
        .body = "v=0\r\n",
    });
    defer invite.deinit(allocator);
    try invite.validate();
    var client_tx = try sip.transaction.ClientTransaction.start(&invite, .{}, 0);
    var server_tx = try sip.transaction.ServerTransaction.init(&invite, .{});

    var ringing = try buildResponse(allocator, .{
        .status = 180,
        .branch = "z9hG4bKinvite1",
        .cseq = 10,
        .cseq_method = "INVITE",
    });
    defer ringing.deinit(allocator);
    try ringing.validate();
    try std.testing.expectEqual(
        sip.transaction.ClientAction.deliver_provisional,
        try client_tx.handleResponse(&ringing, 100),
    );
    try std.testing.expectEqual(
        sip.transaction.ServerAction.send_response,
        try server_tx.sendResponse(&ringing, 100),
    );

    var busy = try buildResponse(allocator, .{
        .status = 486,
        .branch = "z9hG4bKinvite1",
        .cseq = 10,
        .cseq_method = "INVITE",
    });
    defer busy.deinit(allocator);
    try busy.validate();
    try std.testing.expectEqual(
        sip.transaction.ClientAction.acknowledge_and_deliver_final,
        try client_tx.handleResponse(&busy, 200),
    );
    try std.testing.expectEqual(
        sip.transaction.ServerAction.send_response,
        try server_tx.sendResponse(&busy, 200),
    );
    const ack_wire = try sip.message.renderAckForNon2xx(allocator, &invite, &busy);
    defer allocator.free(ack_wire);
    var ack = try sip.message.parseRequest(allocator, ack_wire, .{});
    defer ack.deinit(allocator);
    try ack.validate();
    try std.testing.expectEqual(
        sip.transaction.ServerAction.none,
        try server_tx.handleAck(&ack, 300),
    );

    var second_invite = try buildRequest(allocator, .{
        .method = "INVITE",
        .request_uri = "sip:bob@example.com",
        .branch = "z9hG4bKinvite2",
        .cseq = 11,
        .to = "<sip:bob@example.com>",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "<sip:alice@pc33.example.com>" },
        },
        .content_type = "application/sdp",
        .body = "v=0\r\n",
    });
    defer second_invite.deinit(allocator);
    var second_tx = try sip.transaction.ClientTransaction.start(
        &second_invite,
        .{},
        1_000,
    );
    var ok = try buildResponse(allocator, .{
        .status = 200,
        .branch = "z9hG4bKinvite2",
        .cseq = 11,
        .cseq_method = "INVITE",
        .extra_headers = &.{
            .{ .name = "Contact", .value = "<sip:bob@pc33.example.com>" },
        },
    });
    defer ok.deinit(allocator);
    try ok.validate();
    try std.testing.expectEqual(
        sip.transaction.ClientAction.deliver_final,
        try second_tx.handleResponse(&ok, 1_100),
    );

    var ack_2xx = try buildRequest(allocator, .{
        .method = "ACK",
        .request_uri = "sip:bob@pc33.example.com",
        .branch = "z9hG4bKack2",
        .cseq = 11,
        .to = ok.header("To").?,
    });
    defer ack_2xx.deinit(allocator);
    try ack_2xx.validate();

    var bye = try buildRequest(allocator, .{
        .method = "BYE",
        .request_uri = "sip:bob@pc33.example.com",
        .branch = "z9hG4bKbye1",
        .cseq = 12,
        .to = ok.header("To").?,
    });
    defer bye.deinit(allocator);
    try bye.validate();
    var bye_client = try sip.transaction.ClientTransaction.start(&bye, .{}, 2_000);
    var bye_server = try sip.transaction.ServerTransaction.init(&bye, .{});
    var bye_ok = try buildResponse(allocator, .{
        .status = 200,
        .branch = "z9hG4bKbye1",
        .cseq = 12,
        .cseq_method = "BYE",
    });
    defer bye_ok.deinit(allocator);
    try bye_ok.validate();
    try std.testing.expectEqual(
        sip.transaction.ClientAction.deliver_final,
        try bye_client.handleResponse(&bye_ok, 2_100),
    );
    try std.testing.expectEqual(
        sip.transaction.ServerAction.send_response,
        try bye_server.sendResponse(&bye_ok, 2_100),
    );
}

test "rivulet_sip MESSAGE preserves opaque body and server cleanup timer" {
    const allocator = std.testing.allocator;
    var message = try buildRequest(allocator, .{
        .method = "MESSAGE",
        .request_uri = "sip:bob@example.com",
        .branch = "z9hG4bKmsg1",
        .cseq = 1,
        .to = "<sip:bob@example.com>",
        .content_type = "text/plain",
        .body = "catalog-request",
    });
    defer message.deinit(allocator);
    try message.validate();
    try std.testing.expectEqualStrings("catalog-request", message.body);

    var server = try sip.transaction.ServerTransaction.init(&message, .{});
    var accepted = try buildResponse(allocator, .{
        .status = 202,
        .branch = "z9hG4bKmsg1",
        .cseq = 1,
        .cseq_method = "MESSAGE",
    });
    defer accepted.deinit(allocator);
    try accepted.validate();
    try std.testing.expectEqual(
        sip.transaction.ServerAction.send_response,
        try server.sendResponse(&accepted, 0),
    );
    try std.testing.expectEqual(
        sip.transaction.ServerAction.none,
        try server.poll(32_000_000),
    );
    try std.testing.expectEqual(sip.transaction.ServerState.terminated, server.state);
}
