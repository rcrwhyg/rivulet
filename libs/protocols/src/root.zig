const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const rtmp_pkg = @import("rivulet_rtmp");
const rtsp_pkg = @import("rivulet_rtsp");

pub const version = "0.3.0";
pub const fuzz = @import("fuzz.zig");
pub const bridge = @import("bridge.zig");
pub const conformance = @import("rtsp/conformance.zig");
pub const soak = @import("soak.zig");
pub const codec_conformance = @import("codec_conformance.zig");
const gb28181_media = @import("gb28181/media.zig");
pub const gb28181 = struct {
    pub const media = gb28181_media;
    pub const PsDemuxer = gb28181_media.PsDemuxer;
    pub const RtpReceiver = gb28181_media.RtpReceiver;
    pub const MediaBridge = gb28181_media.MediaBridge;
    pub const BridgeConfig = gb28181_media.BridgeConfig;
    pub const DemuxedPes = gb28181_media.DemuxedPes;
    pub const ReceivedPes = gb28181_media.ReceivedPes;
};
pub const rtmp = struct {
    pub const errors = rtmp_pkg.errors.RtmpError;
    pub const ServerHandshake = rtmp_pkg.handshake.ServerHandshake;
    pub const ChunkDecoder = rtmp_pkg.chunk.ChunkDecoder;
    pub const OwnedMessage = rtmp_pkg.chunk.OwnedMessage;
    pub const MessageTypeId = rtmp_pkg.chunk.MessageTypeId;
    pub const AmfError = rtmp_pkg.amf0.AmfError;
    pub const AmfValue = rtmp_pkg.amf0.Value;
    pub const Value = rtmp_pkg.amf0.Value;
    pub const AmfObject = rtmp_pkg.amf0.ObjectMap;
    pub const ObjectMap = rtmp_pkg.amf0.ObjectMap;
    pub const AmfParsed = rtmp_pkg.amf0.Parsed;
    pub const decodeAmf = rtmp_pkg.amf0.decodeAll;
    pub const encodeAmf = rtmp_pkg.amf0.encode;
    pub const encodeAmfAll = rtmp_pkg.amf0.encodeAll;
    pub const Command = rtmp_pkg.command.Command;
    pub const KnownCommand = rtmp_pkg.command.KnownCommand;
    pub const CommandError = rtmp_pkg.command.CommandError;
    pub const DecodeError = rtmp_pkg.command.DecodeError;
    pub const command = struct {
        pub const decode = rtmp_pkg.command.decode;
        pub const encode = rtmp_pkg.command.encode;
        pub const encodeKnown = rtmp_pkg.command.encodeKnown;
    };
    pub const ParsedCommand = rtmp_pkg.command.ParsedCommand;
    pub const decodeCommand = rtmp_pkg.command.decode;
    pub const encodeCommand = rtmp_pkg.command.encode;
    pub const encodeKnownCommand = rtmp_pkg.command.encodeKnown;
    pub const MediaDemuxer = @import("rtmp/media.zig").Demuxer;
    pub const MediaEvent = @import("rtmp/media.zig").MediaEvent;
    pub const DemuxedFrame = @import("rtmp/media.zig").DemuxedFrame;
    pub const decodeAudioHeader = @import("rtmp/media.zig").decodeAudioHeader;
    pub const decodeVideoHeader = @import("rtmp/media.zig").decodeVideoHeader;
    pub const MediaError = @import("rtmp/media.zig").MediaError;
};
pub const rtsp = struct {
    pub const errors = rtsp_pkg.errors.RtspError;
    pub const Method = rtsp_pkg.message.Method;
    pub const Header = rtsp_pkg.message.Header;
    pub const Request = rtsp_pkg.message.Request;
    pub const Response = rtsp_pkg.message.Response;
    pub const parseRequest = rtsp_pkg.message.parseRequest;
    pub const parseResponse = rtsp_pkg.message.parseResponse;
    pub const renderRequest = rtsp_pkg.message.renderRequest;
    pub const renderResponse = rtsp_pkg.message.renderResponse;
    pub const SessionCore = rtsp_pkg.session.SessionCore;
    pub const SessionState = rtsp_pkg.session.SessionState;
    pub const HandleResult = rtsp_pkg.session.HandleResult;
    pub const SdpError = @import("rtsp/sdp.zig").SdpError;
    pub const MediaKind = @import("rtsp/sdp.zig").MediaKind;
    pub const RtpMap = @import("rtsp/sdp.zig").RtpMap;
    pub const MediaDescription = @import("rtsp/sdp.zig").MediaDescription;
    pub const ParsedSession = @import("rtsp/sdp.zig").ParsedSession;
    pub const buildSdp = @import("rtsp/sdp.zig").build;
    pub const parseSdp = @import("rtsp/sdp.zig").parse;
    pub const transport = struct {
        pub const Error = rtsp_pkg.transport.TransportError;
        pub const Offer = rtsp_pkg.transport.Offer;
        pub const Negotiated = rtsp_pkg.transport.Negotiated;
        pub const Policy = rtsp_pkg.transport.Policy;
        pub const negotiate = rtsp_pkg.transport.negotiate;
    };
    pub const interleaved = struct {
        pub const Error = rtsp_pkg.interleaved.InterleavedError;
        pub const Frame = rtsp_pkg.interleaved.Frame;
        pub const Framer = rtsp_pkg.interleaved.Framer;
        pub const Router = rtsp_pkg.interleaved.Router;
        pub const Binding = rtsp_pkg.interleaved.Binding;
        pub const BoundPacket = rtsp_pkg.interleaved.BoundPacket;
        pub const parseExact = rtsp_pkg.interleaved.parseExact;
        pub const encode = rtsp_pkg.interleaved.encode;
    };
    pub const rtp = struct {
        pub const Error = @import("rtsp/rtp.zig").RtpError;
        pub const analysis = @import("rtsp/rtp.zig").analysis;
        pub const rtx_cache = @import("rtsp/rtp.zig").rtx_cache;
        pub const Span = @import("rtsp/rtp.zig").Span;
        pub const Packet = @import("rtsp/rtp.zig").Packet;
        pub const Outbound = @import("rtsp/rtp.zig").Outbound;
        pub const Extension = @import("rtsp/rtp.zig").Extension;
        pub const ValidationMode = @import("rtsp/rtp.zig").ValidationMode;
        pub const ParseOptions = @import("rtsp/rtp.zig").ParseOptions;
        pub const PacketOffsets = @import("rtsp/rtp.zig").PacketOffsets;
        pub const MultiplexedPacketKind =
            @import("rtsp/rtp.zig").MultiplexedPacketKind;
        pub const parse = @import("rtsp/rtp.zig").parse;
        pub const parseWithOptions = @import("rtsp/rtp.zig").parseWithOptions;
        pub const encode = @import("rtsp/rtp.zig").encode;
        pub const classifyMultiplexedPacket =
            @import("rtsp/rtp.zig").classifyMultiplexedPacket;
        pub const isRtpPayloadTypeAllowedForRtcpMultiplex =
            @import("rtsp/rtp.zig").isRtpPayloadTypeAllowedForRtcpMultiplex;
    };
    pub const rtcp = struct {
        pub const Error = @import("rtsp/rtcp.zig").RtcpError;
        pub const Span = @import("rtsp/rtcp.zig").Span;
        pub const Compound = @import("rtsp/rtcp.zig").Compound;
        pub const Packet = @import("rtsp/rtcp.zig").Packet;
        pub const Outbound = @import("rtsp/rtcp.zig").Outbound;
        pub const Report = @import("rtsp/rtcp.zig").Report;
        pub const SenderReport = @import("rtsp/rtcp.zig").SenderReport;
        pub const ReceiverReport = @import("rtsp/rtcp.zig").ReceiverReport;
        pub const SourceDescription = @import("rtsp/rtcp.zig").SourceDescription;
        pub const UnknownPacket = @import("rtsp/rtcp.zig").UnknownPacket;
        pub const Framing = @import("rtsp/rtcp.zig").Framing;
        pub const ParseOptions = @import("rtsp/rtcp.zig").ParseOptions;
        pub const parseCompound = @import("rtsp/rtcp.zig").parseCompound;
        pub const parseCompoundWithOptions =
            @import("rtsp/rtcp.zig").parseCompoundWithOptions;
        pub const encodeCompound = @import("rtsp/rtcp.zig").encodeCompound;
    };
};

comptime {
    _ = rtmp;
    _ = rtsp;
    _ = bridge;
    _ = conformance;
    _ = soak;
    _ = codec_conformance;
    _ = gb28181;
}

test "protocol module exposes sans-I/O primitives" {
    try std.testing.expectEqualStrings("0.3.0", version);
    try std.testing.expectEqualStrings(media.version, "0.1.0");
    try std.testing.expectEqualStrings(net.version, "0.1.0");
    try std.testing.expect(rtmp.ServerHandshake != void);
    try std.testing.expect(rtmp.ChunkDecoder != void);
    try std.testing.expect(rtsp.Request != void);
    try std.testing.expect(rtsp.ParsedSession != void);
    try std.testing.expect(rtsp.SessionCore != void);
    try std.testing.expect(rtsp.rtp.Packet != void);
    try std.testing.expect(rtsp.rtcp.Compound != void);
    try std.testing.expect(rtsp.transport.Offer != void);
    try std.testing.expect(rtsp.interleaved.Router != void);
    try std.testing.expect(rtmp.Command != void);
    try std.testing.expect(rtmp.MediaDemuxer != void);
    try std.testing.expect(bridge.RtmpProducerBridge != void);
    try std.testing.expect(bridge.RtpProducerBridge != void);
    try std.testing.expect(gb28181.media.PsDemuxer != void);
    try std.testing.expect(gb28181.media.RtpReceiver != void);
    try std.testing.expect(gb28181.media.MediaBridge != void);
    try std.testing.expect(@TypeOf(conformance.udpPlaybackConformance) != void);
    try std.testing.expect(soak.session_count == 1000);
    try std.testing.expect(@TypeOf(codec_conformance.parseAvcDecoderRecord) != void);
    try std.testing.expect(@TypeOf(codec_conformance.parseAacAudioSpecificConfig) != void);
}
