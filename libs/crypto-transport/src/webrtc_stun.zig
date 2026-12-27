const std = @import("std");
const stun = @import("rivulet_stun");

pub const StunError = stun.StunError;
pub const Error = stun.Error;
pub const magic_cookie = stun.magic_cookie;
pub const header_length = stun.header_length;
pub const transaction_id_length = stun.transaction_id_length;
pub const max_message = stun.max_message;
pub const fingerprint_xor = stun.fingerprint_xor;

pub const attribute_mapped_address = stun.attribute_mapped_address;
pub const attribute_username = stun.attribute_username;
pub const attribute_message_integrity = stun.attribute_message_integrity;
pub const attribute_error_code = stun.attribute_error_code;
pub const attribute_unknown_attributes = stun.attribute_unknown_attributes;
pub const attribute_realm = stun.attribute_realm;
pub const attribute_nonce = stun.attribute_nonce;
pub const attribute_xor_mapped_address = stun.attribute_xor_mapped_address;
pub const attribute_priority = stun.attribute_priority;
pub const attribute_use_candidate = stun.attribute_use_candidate;
pub const attribute_software = stun.attribute_software;
pub const attribute_alternate_server = stun.attribute_alternate_server;
pub const attribute_fingerprint = stun.attribute_fingerprint;
pub const attribute_ice_controlled = stun.attribute_ice_controlled;
pub const attribute_ice_controlling = stun.attribute_ice_controlling;

pub const MessageClass = stun.MessageClass;
pub const Method = stun.Method;
pub const AddressFamily = stun.AddressFamily;
pub const Address = stun.Address;
pub const Endpoint = stun.Endpoint;
pub const Attribute = stun.Attribute;
pub const ErrorCode = stun.ErrorCode;
pub const Message = stun.Message;
pub const AttributeIterator = stun.AttributeIterator;

pub const encodeMessageType = stun.encodeMessageType;
pub const parseExact = stun.parseExact;
pub const parsePrefix = stun.parsePrefix;
pub const Builder = stun.Builder;
pub const parseMappedAddress = stun.parseMappedAddress;
pub const parseXorMappedAddress = stun.parseXorMappedAddress;
pub const parseErrorCode = stun.parseErrorCode;

test "crypto transport re-exports canonical rivulet_stun API" {
    try std.testing.expect(stun.Message == Message);
    try std.testing.expect(stun.Endpoint == Endpoint);
    try std.testing.expect(@TypeOf(parseExact) != void);
    try std.testing.expect(@TypeOf(Builder.init) != void);
}
