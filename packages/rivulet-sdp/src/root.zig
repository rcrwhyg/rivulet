//! Sans-I/O constrained SDP codecs used by Rivulet RTSP and WebRTC signaling.
//! The package consolidates shared SDP syntax and types while keeping RTSP
//! session descriptions and WebRTC WHIP/WHEP offers/answers explicit.

const types = @import("types.zig");

pub const webrtc = @import("webrtc.zig");
pub const rtsp = @import("rtsp.zig");

pub const SdpError = types.SdpError;
pub const Error = types.Error;

pub const max_tracks = types.max_tracks;
pub const max_media = types.max_media;
pub const max_header_extensions = types.max_header_extensions;
pub const max_rtp_codecs = types.max_rtp_codecs;
pub const max_ice_ufrag = types.max_ice_ufrag;
pub const max_ice_password = types.max_ice_password;
pub const max_trickle_fragment_bytes = types.max_trickle_fragment_bytes;
pub const sha256_fingerprint_length = types.sha256_fingerprint_length;
pub const fingerprint_text_length = types.fingerprint_text_length;

pub const MediaKind = types.MediaKind;
pub const Direction = types.Direction;
pub const SetupRole = types.SetupRole;
pub const AddressFamily = types.AddressFamily;
pub const Address = types.Address;
pub const Endpoint = types.Endpoint;
pub const Fingerprint = types.Fingerprint;
pub const RtpMap = types.RtpMap;
pub const RtpHeaderExtension = types.RtpHeaderExtension;
pub const CandidateType = types.CandidateType;
pub const Candidate = types.Candidate;
pub const Track = types.Track;
pub const DataChannelSection = types.DataChannelSection;
pub const RejectedMedia = types.RejectedMedia;
pub const SectionRef = types.SectionRef;
pub const ParsedSdp = types.ParsedSdp;
pub const SessionRole = types.SessionRole;
pub const AnswerOptions = types.AnswerOptions;
pub const CodecPreference = types.CodecPreference;
pub const OfferOptions = types.OfferOptions;

pub const parseRtpMap = types.parseRtpMap;

pub const parseOffer = webrtc.parseOffer;
pub const parseOfferWithPreference = webrtc.parseOfferWithPreference;
pub const parseOfferWithOptions = webrtc.parseOfferWithOptions;
pub const buildAnswer = webrtc.buildAnswer;
pub const validateTrickleIceFragment = webrtc.validateTrickleIceFragment;
