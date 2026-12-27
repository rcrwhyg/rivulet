const std = @import("std");

pub const CodecConformanceError = error{
    Truncated,
    ProtocolViolation,
    UnsupportedConfiguration,
};

pub const max_avc_parameter_sets = 31;

pub const AvcDecoderRecord = struct {
    configuration_version: u8,
    profile: u8,
    compatibility: u8,
    level: u8,
    length_size: u8,
    sequence_parameter_sets: [max_avc_parameter_sets][]const u8 = @splat(@as([]const u8, &.{})),
    sequence_parameter_set_count: u8 = 0,
    picture_parameter_sets: [max_avc_parameter_sets][]const u8 = @splat(@as([]const u8, &.{})),
    picture_parameter_set_count: u8 = 0,
};

pub const AudioSpecificConfig = struct {
    object_type: u32,
    sampling_frequency_index: u8,
    channel_configuration: u8,
    bytes_consumed: usize,
};

pub const AdtsFrame = struct {
    mpeg_version: u2,
    protection_absent: bool,
    profile: u8,
    sampling_frequency_index: u8,
    channel_configuration: u8,
    frame_length: usize,
    payload: []const u8,
};

const sampling_rates = [_]u32{
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050,
    16000, 12000, 11025, 8000,  7350,  0,     0,     0,
};

/// Validates an AVCDecoderConfigurationRecord (AVCC) and borrows its NAL units.
pub fn parseAvcDecoderRecord(input: []const u8) CodecConformanceError!AvcDecoderRecord {
    if (input.len < 7) return error.Truncated;
    const configuration_version = input[0];
    if (configuration_version != 1) return error.UnsupportedConfiguration;
    const profile = input[1];
    const compatibility = input[2];
    const level = input[3];
    if (profile == 0 or level == 0) return error.ProtocolViolation;
    if ((input[4] & 0xfc) != 0xfc) return error.ProtocolViolation;
    const length_size = (input[4] & 0x03) + 1;
    const sequence_count: usize = input[5] & 0x1f;
    if (sequence_count == 0 or sequence_count > 31) return error.ProtocolViolation;

    var cursor: usize = 6;
    var sequence_sets: [max_avc_parameter_sets][]const u8 =
        @splat(@as([]const u8, &.{}));
    for (0..sequence_count) |index| {
        if (input.len < cursor + 2) return error.Truncated;
        const length = std.mem.readInt(u16, input[cursor..][0..2], .big);
        cursor += 2;
        if (length == 0 or input.len < cursor + length) return error.Truncated;
        const nal = input[cursor..][0..length];
        try validateAvcNaluHeader(nal);
        sequence_sets[index] = nal;
        cursor += length;
    }
    if (input.len <= cursor) return error.Truncated;
    const picture_count: usize = input[cursor] & 0x1f;
    cursor += 1;
    if (picture_count == 0 or picture_count > 31) return error.ProtocolViolation;
    var picture_sets: [max_avc_parameter_sets][]const u8 =
        @splat(@as([]const u8, &.{}));
    for (0..picture_count) |index| {
        if (input.len < cursor + 2) return error.Truncated;
        const length = std.mem.readInt(u16, input[cursor..][0..2], .big);
        cursor += 2;
        if (length == 0 or input.len < cursor + length) return error.Truncated;
        const nal = input[cursor..][0..length];
        try validateAvcNaluHeader(nal);
        picture_sets[index] = nal;
        cursor += length;
    }

    return .{
        .configuration_version = configuration_version,
        .profile = profile,
        .compatibility = compatibility,
        .level = level,
        .length_size = length_size,
        .sequence_parameter_sets = sequence_sets,
        .sequence_parameter_set_count = @intCast(sequence_count),
        .picture_parameter_sets = picture_sets,
        .picture_parameter_set_count = @intCast(picture_count),
    };
}

/// Validates a length-prefixed AVCC access unit without decoding NAL payloads.
pub fn parseAvcAccessUnit(input: []const u8, length_size: u8) CodecConformanceError!AvcAccessUnit {
    if (length_size < 1 or length_size > 4 or input.len < length_size + 2) return error.ProtocolViolation;
    var cursor: usize = 0;
    var length: usize = 0;
    for (0..length_size) |_| {
        length = (length << 8) | input[cursor];
        cursor += 1;
    }
    if (length == 0 or input.len < cursor + length or input.len != cursor + length) return error.ProtocolViolation;
    const nalu = input[cursor..][0..length];
    try validateAvcNaluHeader(nalu);
    return .{ .length_size = length_size, .nalu = nalu };
}

pub const AvcAccessUnit = struct {
    length_size: u8,
    nalu: []const u8,
};

/// Detects an H.264 IDR NAL unit in an Annex B access unit. This is structural
/// wire classification only; NAL payloads are never decoded.
pub fn h264AnnexbKeyframe(input: []const u8) bool {
    var index: usize = 0;
    while (index < input.len) {
        const long_start_code = std.mem.startsWith(u8, input[index..], &.{ 0x00, 0x00, 0x00, 0x01 });
        const short_start_code = std.mem.startsWith(u8, input[index..], &.{ 0x00, 0x00, 0x01 });
        const header_length: usize = if (long_start_code) 4 else if (short_start_code) 3 else 0;
        if (header_length == 0) {
            index += 1;
            continue;
        }
        const nalu_index = index + header_length;
        if (nalu_index >= input.len) return false;
        if ((input[nalu_index] & 0x1f) == 5) return true;
        index = nalu_index;
    }
    return false;
}

/// Validates an AAC AudioSpecificConfig. This checks structural fields only and
/// never decodes audio samples.
pub fn parseAacAudioSpecificConfig(input: []const u8) CodecConformanceError!AudioSpecificConfig {
    if (input.len < 2) return error.Truncated;
    var reader: BitReader = .{ .bytes = input };
    var object_type: u32 = try reader.read(5);
    if (object_type == 31) object_type = 32 + try reader.read(6);
    if (object_type == 0 or object_type > 36) return error.UnsupportedConfiguration;
    const frequency_index: u8 = @intCast(try reader.read(4));
    if (frequency_index == 15) {
        _ = reader.read(24) catch return error.Truncated;
    } else if (frequency_index > 12) {
        return error.UnsupportedConfiguration;
    }
    const channels: u8 = @intCast(try reader.read(4));
    if (channels == 0 or channels > 7) return error.UnsupportedConfiguration;
    if (frequency_index != 15 and sampling_rates[frequency_index] == 0) return error.UnsupportedConfiguration;
    _ = reader.read(1) catch return error.Truncated; // frameLengthFlag
    const depends = reader.read(1) catch return error.Truncated; // dependsOnCoreCoder
    if (depends != 0) {
        _ = reader.read(14) catch return error.Truncated;
    }
    return .{
        .object_type = object_type,
        .sampling_frequency_index = frequency_index,
        .channel_configuration = channels,
        .bytes_consumed = reader.position,
    };
}

/// Validates an AAC ADTS frame envelope. Payload bytes remain opaque.
pub fn parseAacAdtsFrame(input: []const u8) CodecConformanceError!AdtsFrame {
    if (input.len < 7) return error.Truncated;
    if (input[0] != 0xff or (input[1] & 0xf0) != 0xf0) return error.ProtocolViolation;
    const mpeg_version: u2 = @intCast((input[1] >> 3) & 0x03);
    const layer: u2 = @intCast((input[1] >> 1) & 0x03);
    if (layer != 0) return error.ProtocolViolation;
    const protection_absent = (input[1] & 0x01) != 0;
    const profile: u8 = (input[2] >> 6) & 0x03;
    const frequency_index: u8 = (input[2] >> 2) & 0x0f;
    const channel_configuration: u8 = ((input[2] & 0x01) << 2) | ((input[3] >> 6) & 0x03);
    if (frequency_index > 12 or channel_configuration == 0 or channel_configuration > 7) return error.UnsupportedConfiguration;
    const frame_length = (@as(usize, input[3] & 0x03) << 11) |
        (@as(usize, input[4]) << 3) |
        (@as(usize, input[5] & 0xe0) >> 5);
    const header_length: usize = if (protection_absent) 7 else 9;
    if (frame_length < header_length + 1 or input.len != frame_length) return error.ProtocolViolation;
    return .{
        .mpeg_version = mpeg_version,
        .protection_absent = protection_absent,
        .profile = profile + 1,
        .sampling_frequency_index = frequency_index,
        .channel_configuration = channel_configuration,
        .frame_length = frame_length,
        .payload = input[header_length..],
    };
}

fn validateAvcNaluHeader(nalu: []const u8) CodecConformanceError!void {
    if (nalu.len < 2) return error.Truncated;
    if ((nalu[0] & 0x80) != 0) return error.ProtocolViolation;
    const nal_type = nalu[0] & 0x1f;
    if (nal_type == 0 or nal_type > 31) return error.ProtocolViolation;
}

const BitReader = struct {
    bytes: []const u8,
    byte_index: usize = 0,
    bit_index: u3 = 0,
    position: usize = 0,

    fn read(self: *BitReader, count: u8) CodecConformanceError!u32 {
        if (count == 0 or count > 24) return error.ProtocolViolation;
        var value: u32 = 0;
        for (0..count) |_| {
            if (self.byte_index >= self.bytes.len) return error.Truncated;
            const bit = (self.bytes[self.byte_index] >> (7 - self.bit_index)) & 0x01;
            value = (value << 1) | bit;
            if (self.bit_index == 7) {
                self.bit_index = 0;
                self.byte_index += 1;
            } else {
                self.bit_index += 1;
            }
            self.position += 1;
        }
        return value;
    }
};

const avc_decoder_vector = [_]u8{
    0x01, 0x64, 0x00, 0x28, 0xff, 0xe1, 0x00, 0x04, 0x67, 0x42,
    0xc0, 0x1e, 0x01, 0x00, 0x07, 0x68, 0xce, 0x3c, 0x80, 0x00,
    0x01, 0x60,
};

test "AVC decoder configuration record conforms to AVCC structure" {
    const record = try parseAvcDecoderRecord(&avc_decoder_vector);
    try std.testing.expectEqual(@as(u8, 1), record.configuration_version);
    try std.testing.expectEqual(@as(u8, 100), record.profile);
    try std.testing.expectEqual(@as(u8, 40), record.level);
    try std.testing.expectEqual(@as(u8, 4), record.length_size);
    try std.testing.expectEqual(@as(u8, 1), record.sequence_parameter_set_count);
    try std.testing.expectEqual(@as(u8, 1), record.picture_parameter_set_count);
    try std.testing.expectEqual(@as(u8, 0x67), record.sequence_parameter_sets[0][0]);
    try std.testing.expectEqual(@as(u8, 0x68), record.picture_parameter_sets[0][0]);
}

test "AVCC access unit validates NAL boundary and length prefix" {
    const nalu = [_]u8{ 0x65, 0x88, 0x84, 0x00, 0x10 };
    var input: [9]u8 = undefined;
    std.mem.writeInt(u32, input[0..4], nalu.len, .big);
    @memcpy(input[4..], &nalu);
    const access_unit = try parseAvcAccessUnit(&input, 4);
    try std.testing.expectEqual(@as(u8, 4), access_unit.length_size);
    try std.testing.expectEqualSlices(u8, &nalu, access_unit.nalu);

    input[3] = 0;
    try std.testing.expectError(error.ProtocolViolation, parseAvcAccessUnit(&input, 4));
}

test "Annex B H264 IDR keyframes are classified without decoding payloads" {
    const aud_idr = &[_]u8{
        0x00, 0x00, 0x00, 0x01, 0x09, 0x10,
        0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    try std.testing.expect(h264AnnexbKeyframe(aud_idr));
    try std.testing.expect(!h264AnnexbKeyframe(&.{ 0x00, 0x00, 0x01, 0x41, 0x9a }));
    try std.testing.expect(!h264AnnexbKeyframe(&.{ 0x00, 0x00, 0x01 }));
    try std.testing.expect(!h264AnnexbKeyframe(&.{ 0x00, 0x00 }));
}

test "AAC AudioSpecificConfig conforms to AAC-LC 44100 Hz stereo" {
    const config = try parseAacAudioSpecificConfig(&.{ 0x12, 0x10 });
    try std.testing.expectEqual(@as(u16, 2), config.object_type);
    try std.testing.expectEqual(@as(u8, 4), config.sampling_frequency_index);
    try std.testing.expectEqual(@as(u8, 2), config.channel_configuration);
    try std.testing.expectEqual(@as(u32, 44100), sampling_rates[config.sampling_frequency_index]);
    try std.testing.expectEqual(@as(usize, 15), config.bytes_consumed);
}

test "AAC ADTS envelope validates length and opaque payload boundary" {
    const payload = [_]u8{ 0x21, 0x10, 0x2c, 0xfd, 0xde, 0x80 };
    var input: [13]u8 = undefined;
    input[0] = 0xff;
    input[1] = 0xf1; // MPEG-4, no CRC
    input[2] = 0x50; // AAC-LC profile, 44.1 kHz, first channel bit
    input[3] = 0x80 | @as(u8, @intCast(payload.len + 7 >> 11 & 0x03));
    input[4] = @truncate((payload.len + 7) >> 3);
    input[5] = @truncate((payload.len + 7) << 5);
    input[6] = 0xfc;
    @memcpy(input[7..], &payload);
    const frame = try parseAacAdtsFrame(&input);
    try std.testing.expect(frame.protection_absent);
    try std.testing.expectEqual(@as(u8, 2), frame.profile);
    try std.testing.expectEqual(@as(u8, 4), frame.sampling_frequency_index);
    try std.testing.expectEqual(@as(u8, 2), frame.channel_configuration);
    try std.testing.expectEqual(@as(usize, 13), frame.frame_length);
    try std.testing.expectEqualSlices(u8, &payload, frame.payload);
}
