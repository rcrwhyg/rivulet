const std = @import("std");
const sdp = @import("rivulet_sdp");

pub const SdpError = sdp.SdpError;
pub const max_tracks = sdp.max_tracks;
pub const max_header_extensions = sdp.max_header_extensions;
pub const max_rtp_codecs = sdp.max_rtp_codecs;
pub const max_ice_ufrag = sdp.max_ice_ufrag;
pub const max_ice_password = sdp.max_ice_password;
pub const sha256_fingerprint_length = sdp.sha256_fingerprint_length;
pub const fingerprint_text_length = sdp.fingerprint_text_length;
pub const MediaKind = sdp.MediaKind;
pub const Direction = sdp.Direction;
pub const SetupRole = sdp.SetupRole;
pub const AddressFamily = sdp.AddressFamily;
pub const Address = sdp.Address;
pub const Endpoint = sdp.Endpoint;
pub const Fingerprint = sdp.Fingerprint;
pub const Track = sdp.Track;
pub const DataChannelSection = sdp.DataChannelSection;
pub const RtpHeaderExtension = sdp.RtpHeaderExtension;
pub const ParsedSdp = sdp.ParsedSdp;
pub const CandidateType = sdp.CandidateType;
pub const Candidate = sdp.Candidate;
pub const SessionRole = sdp.SessionRole;
pub const AnswerOptions = sdp.AnswerOptions;
pub const CodecPreference = sdp.CodecPreference;
pub const OfferOptions = sdp.OfferOptions;
pub const parseOffer = sdp.parseOffer;
pub const parseOfferWithPreference = sdp.parseOfferWithPreference;
pub const parseOfferWithOptions = sdp.parseOfferWithOptions;
pub const buildAnswer = sdp.buildAnswer;
pub const validateTrickleIceFragment = sdp.validateTrickleIceFragment;

test "crypto transport re-exports canonical rivulet_sdp API" {
    try std.testing.expect(sdp.Fingerprint == Fingerprint);
    try std.testing.expect(sdp.Endpoint == Endpoint);
    try std.testing.expect(@TypeOf(parseOffer) != void);
    try std.testing.expect(@TypeOf(buildAnswer) != void);
}
