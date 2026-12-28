const std = @import("std");
const rtmp = @import("rivulet_rtmp");
const rtp = @import("rivulet_rtp");
const rtsp = @import("rivulet_rtsp");
const formats = @import("rivulet-formats");

const rtmp_chunk = @embedFile("rtmp_chunk_type0.bin");
const rtmp_amf = @embedFile("rtmp_connect_amf0.bin");
const rtp_wire = @embedFile("rtp_basic.bin");
const rtcp_wire = @embedFile("rtcp_rr_empty.bin");
const interleaved_wire = @embedFile("rtsp_interleaved_rtp.bin");
const interop_fixture = @embedFile("http_flv_smoke.flv");

test "golden RTMP type 0 chunk matches assembled command carrier" {
    var decoder = try rtmp.chunk.ChunkDecoder.init(std.testing.allocator, 128, 1024, 8);
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(rtmp.chunk.OwnedMessage) = .empty;
    defer {
        for (messages.items) |*message| message.deinit(std.testing.allocator);
        messages.deinit(std.testing.allocator);
    }
    _ = try decoder.feed(rtmp_chunk, &messages);
    try std.testing.expectEqual(@as(usize, 1), messages.items.len);
    try std.testing.expectEqual(@as(u8, 20), messages.items[0].type_id);
    try std.testing.expectEqual(@as(i32, 42), messages.items[0].stream_id);
    try std.testing.expectEqual(@as(u32, 1_000_000), messages.items[0].timestamp);
    try std.testing.expectEqualStrings("hello", messages.items[0].payload);
}

test "golden AMF0 payload matches a connect command" {
    var parsed = try rtmp.command.decode(std.testing.allocator, rtmp_amf);
    defer parsed.deinit();
    try std.testing.expectEqual(rtmp.command.KnownCommand.connect, parsed.command.known().?);
    try std.testing.expectEqual(@as(i32, 1), parsed.command.transactionInteger().?);
}

test "golden RTP packet matches marker-less payload type 96" {
    const packet = try rtp.parse(rtp_wire);
    try std.testing.expectEqual(@as(u16, 1), packet.sequence);
    try std.testing.expectEqual(@as(u32, 2), packet.timestamp);
    try std.testing.expectEqual(@as(u32, 3), packet.ssrc);
    try std.testing.expectEqualStrings("AB", packet.payload);
}

test "golden RTCP packet matches an empty receiver report" {
    var compound = try rtp.rtcp.parseCompound(std.testing.allocator, rtcp_wire);
    defer compound.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), compound.packets.len);
    const report = compound.packets[0].receiver_report;
    try std.testing.expectEqual(@as(u32, 0x12345678), report.sender_ssrc);
    try std.testing.expectEqual(@as(usize, 0), report.reports.len);
}

test "golden RTSP interleaved frame matches channel zero RTP" {
    const frame = try rtsp.interleaved.parseExact(interleaved_wire);
    try std.testing.expectEqual(@as(u8, 0), frame.channel);
    try std.testing.expectEqualStrings("RTP!", frame.payload);
}

test "committed interop fixture is a valid minimal FLV sequence stream" {
    const header = try formats.flv.parseHeader(interop_fixture);
    try std.testing.expect(header.video);
    try std.testing.expect(header.audio);
    const tags = try formats.flv.parseContainer(interop_fixture[formats.flv.header_length..], std.testing.allocator);
    defer std.testing.allocator.free(tags);
    try std.testing.expectEqual(@as(usize, 1), tags.len);
    try std.testing.expectEqual(formats.flv.TagType.video, tags[0].type);
    try std.testing.expectEqual(@as(u8, 0x17), tags[0].payload[0]);
}
