const std = @import("std");
const core = @import("rivulet-core");

pub const version = "0.2.0-phase2";
pub const schema_version = 1;
const srt_sequence_modulus: u32 = 1 << 31;
const turn_server_max_credentials: usize = 64;
const turn_server_max_allocations: usize = 1_024;
const turn_server_max_relay_sockets: usize = 256;
const sip_max_credentials: usize = 64;

pub const ServerConfig = struct {
    id: []const u8 = &.{},
    data_dir: []const u8 = "./data",
};

pub const ControlConfig = struct {
    enabled: bool = true,
    listen: []const u8 = "127.0.0.1:8600",
    auth_token: []const u8 = &.{},
    allow_shutdown: bool = false,
};

pub const AuditConfig = struct {
    enabled: bool = true,
    max_records: usize = 1024,
};

pub const MetricsHistoryConfig = struct {
    enabled: bool = false,
    path: []const u8 = "./data/metrics-history.rvmh",
    backup_path: []const u8 = "./data/metrics-history.rvmh.bak",
    backup_generations: usize = 2,
    max_snapshots: usize = 64,
    max_metrics_per_snapshot: usize = 1024,
    max_snapshot_bytes: usize = 1024 * 1024,
    max_file_bytes: usize = 64 * 1024 * 1024,
    save_interval_seconds: u64 = 30,
    retry_interval_seconds: u64 = 5,
    save_on_start: bool = false,
    warning_capacity_percent: u8 = 80,
    critical_capacity_percent: u8 = 95,
};

pub const SrtConfig = struct {
    enabled: bool = false,
    listen: []const u8 = "[::]:9710",
    socket_id: u32 = 0x5352_5400,
    cookie_secret: []const u8 = "change-this-srt-cookie-secret",
    encryption_cipher: []const u8 = "none",
    encryption_passphrase: []const u8 = &.{},
    maximum_transmission_unit: u32 = 1_500,
    maximum_flow_window: u32 = 8_192,
    maximum_sessions: usize = 256,
    maximum_subscriber_frames: usize = 1_024,
    maximum_gop_cache_frames: usize = 128,
    maximum_gop_cache_bytes: usize = 16 * 1024 * 1024,
    maximum_subscriber_payload_bytes: usize = 16 * 1024 * 1024,
    maximum_subscriber_packets_per_poll: usize = 64,
    maximum_subscriber_bytes_per_poll: usize = 256 * 1024,
    maximum_total_subscriber_packets_per_poll: usize = 256,
    maximum_total_subscriber_bytes_per_poll: usize = 1024 * 1024,
    maximum_retransmission_bytes_per_poll: usize = 256 * 1024,
    delivery_delay_us: u32 = 120_000,
    gap_abandonment_timeout_us: u32 = 200_000,
    peer_timeout_ms: u64 = 30_000,
    receive_batch_max: usize = 16,
    track_id: u16 = 1,
    track_kind: []const u8 = "video",
    codec: []const u8 = "h264",
    payload_format: []const u8 = "annexb_elementary",
    clock_rate: u32 = 90_000,
    initial_sequence: u32 = 1,
    streams: []SrtStreamConfig = &.{},
};

pub const SrtStreamConfig = struct {
    tenant: []const u8 = &.{},
    namespace: []const u8 = &.{},
    stream_id: []const u8 = &.{},
};

pub const WebRtcConfig = struct {
    enabled: bool = false,
    listen: []const u8 = "[::]:9720",
    candidate_address: []const u8 = &.{},
    candidate_port: u16 = 0,
    maximum_sessions: usize = 64,
    data_channel_enabled: bool = false,
    data_channel_sctp_port: u16 = 5000,
    data_channel_max_message_size: u32 = 262_144,
    data_channel_maximum_channels: usize = 64,
    data_channel_retransmission_timeout_ms: u64 = 200,
    data_channel_maximum_retransmits: u8 = 5,
    receive_batch_max: usize = 16,
    peer_timeout_ms: u64 = 30_000,
    track_id: u16 = 1,
    payload_type: u7 = 96,
    track_kind: []const u8 = "video",
    codec: []const u8 = "h264",
    payload_format: []const u8 = "rtp_h264",
    clock_rate: u32 = 90_000,
    certificate_der_hex: []const u8 = &.{},
    private_key_hex: []const u8 = &.{},
};

pub const TurnConfig = struct {
    enabled: bool = false,
    server: []const u8 = "127.0.0.1:3478",
    bind: []const u8 = &.{},
    address_family: []const u8 = &.{},
    additional_address_family: []const u8 = &.{},
    username: []const u8 = &.{},
    password: []const u8 = &.{},
    realm: []const u8 = &.{},
    nonce: []const u8 = &.{},
    software: []const u8 = "Rivulet",
    requested_lifetime_seconds: u32 = 600,
    dont_fragment: bool = false,
    initial_retry_ms: u64 = 500,
    maximum_retry_ms: u64 = 1_600,
    maximum_retransmits: u8 = 7,
    automatic_allocation_refresh: bool = true,
    automatic_authentication_retry: bool = true,
    max_inbox_messages: usize = 64,
    maximum_permissions: usize = 32,
    maximum_channels: usize = 16,
    maximum_transactions: usize = 32,
};

pub const TurnServerCredential = struct {
    username: []const u8 = &.{},
    password: []const u8 = &.{},
};

pub const TurnServerConfig = struct {
    enabled: bool = false,
    listen: []const u8 = "127.0.0.1:3478",
    realm: []const u8 = "rivulet",
    nonce: []const u8 = &.{},
    software: []const u8 = "Rivulet TURN",
    credentials: []TurnServerCredential = &.{},
    ipv4_relay_address: []const u8 = "127.0.0.1",
    ipv6_relay_address: []const u8 = &.{},
    relay_port_start: u16 = 49_152,
    relay_port_end: u16 = 49_167,
    default_lifetime_seconds: u32 = 1_200,
    maximum_lifetime_seconds: u32 = 3_600,
    maximum_allocations: usize = 64,
    maximum_allocations_per_user: usize = 16,
    maximum_permissions_per_allocation: usize = 32,
    maximum_channels_per_allocation: usize = 16,
    reservation_lifetime_seconds: u32 = 30,
    maximum_reservations: usize = 64,
    reservation_token_key_hex: []const u8 = &.{},
    supports_dont_fragment: bool = false,
    raw_icmp: bool = false,
    maximum_datagram_size: usize = 65_535,
    tcp_listen: []const u8 = &.{},
    maximum_tcp_connections: usize = 16,
    maximum_tcp_message_size: usize = 16_384,
};

pub const SipCredential = struct {
    username: []const u8 = &.{},
    password: []const u8 = &.{},
};

pub const SipConfig = struct {
    enabled: bool = false,
    udp_listen: []const u8 = "127.0.0.1:5060",
    tcp_listen: []const u8 = "127.0.0.1:5060",
    domain: []const u8 = "rivulet.local",
    realm: []const u8 = "rivulet",
    contact_uri: []const u8 = &.{},
    credentials: []SipCredential = &.{},
    nonce_ttl_seconds: u32 = 300,
    minimum_expires_seconds: u32 = 60,
    default_expires_seconds: u32 = 3_600,
    maximum_expires_seconds: u32 = 86_400,
    maximum_bindings: usize = 1_024,
    maximum_bindings_per_aor: usize = 16,
    maximum_transactions: usize = 256,
    maximum_dialogs: usize = 128,
    maximum_nonces: usize = 256,
    maximum_replay_records: usize = 2_048,
    maximum_messages: usize = 64,
    maximum_message_size: usize = 65_535,
    maximum_tcp_connections: usize = 32,
};

pub const Gb28181Config = struct {
    enabled: bool = false,
    platform_id: []const u8 = "34020000002000000001",
    keepalive_timeout_seconds: u32 = 180,
    maximum_devices: usize = 1_024,
    maximum_catalog_items_per_device: usize = 512,
    maximum_field_bytes: usize = 256,
};

pub const OnvifConfig = struct {
    enabled: bool = false,
    http_listen: []const u8 = "127.0.0.1:8080",
    advertised_host: []const u8 = "127.0.0.1",
    discovery_enabled: bool = true,
    discovery_listen: []const u8 = "0.0.0.0:3702",
    discovery_group: []const u8 = "239.255.255.250:3702",
    device_uuid: []const u8 = &.{},
    device_name: []const u8 = "Rivulet",
    stream_uri: []const u8 = &.{},
    profile_token: []const u8 = "profile_main",
    profile_name: []const u8 = "Rivulet Main",
    width: u16 = 1920,
    height: u16 = 1080,
    frame_rate: u16 = 25,
    bitrate_kbps: u32 = 4096,
    gop_length: u16 = 50,
    username: []const u8 = &.{},
    password: []const u8 = &.{},
    realm: []const u8 = "rivulet",
    nonce_ttl_seconds: u32 = 300,
    /// Maximum WS-Security Created clock skew and replay retention window.
    replay_ttl_seconds: u32 = 300,
    maximum_nonces: usize = 256,
    maximum_replay_records: usize = 2_048,
    maximum_message_bytes: usize = 65_536,
};

pub const LimitsConfig = struct {
    max_streams: usize = 1024,
    max_sessions_per_stream: usize = 128,
    max_tracks_per_stream: usize = 16,
    event_history: usize = 1024,
    max_http_body: usize = 64 * 1024,
};

pub const Config = struct {
    allocator: std.mem.Allocator,
    schema_version: u32 = schema_version,
    server: ServerConfig = .{},
    control: ControlConfig = .{},
    audit: AuditConfig = .{},
    metrics_history: MetricsHistoryConfig = .{},
    srt: SrtConfig = .{},
    webrtc: WebRtcConfig = .{},
    turn: TurnConfig = .{},
    turn_server: TurnServerConfig = .{},
    sip: SipConfig = .{},
    gb28181: Gb28181Config = .{},
    onvif: OnvifConfig = .{},
    limits: LimitsConfig = .{},

    pub fn deinit(self: *Config) void {
        self.allocator.free(self.server.id);
        self.allocator.free(self.server.data_dir);
        self.allocator.free(self.control.listen);
        self.allocator.free(self.control.auth_token);
        self.allocator.free(self.metrics_history.path);
        self.allocator.free(self.metrics_history.backup_path);
        self.allocator.free(self.srt.listen);
        self.allocator.free(self.srt.cookie_secret);
        self.allocator.free(self.srt.encryption_cipher);
        freeSecretBytes(self.allocator, self.srt.encryption_passphrase);
        self.allocator.free(self.srt.track_kind);
        self.allocator.free(self.srt.codec);
        self.allocator.free(self.srt.payload_format);
        self.allocator.free(self.webrtc.listen);
        self.allocator.free(self.webrtc.candidate_address);
        self.allocator.free(self.webrtc.track_kind);
        self.allocator.free(self.webrtc.codec);
        self.allocator.free(self.webrtc.payload_format);
        self.allocator.free(self.webrtc.certificate_der_hex);
        self.allocator.free(self.webrtc.private_key_hex);
        self.allocator.free(self.turn.server);
        self.allocator.free(self.turn.bind);
        self.allocator.free(self.turn.address_family);
        self.allocator.free(self.turn.additional_address_family);
        self.allocator.free(self.turn.username);
        if (self.turn.password.len != 0) {
            std.crypto.secureZero(u8, @constCast(self.turn.password));
        }
        self.allocator.free(self.turn.password);
        self.allocator.free(self.turn.realm);
        self.allocator.free(self.turn.nonce);
        self.allocator.free(self.turn.software);
        self.allocator.free(self.turn_server.listen);
        self.allocator.free(self.turn_server.tcp_listen);
        self.allocator.free(self.turn_server.realm);
        freeSecretBytes(self.allocator, self.turn_server.nonce);
        self.allocator.free(self.turn_server.software);
        self.allocator.free(self.turn_server.ipv4_relay_address);
        self.allocator.free(self.turn_server.ipv6_relay_address);
        freeTurnServerCredentials(self.allocator, self.turn_server.credentials);
        freeSecretBytes(self.allocator, self.turn_server.reservation_token_key_hex);
        self.allocator.free(self.sip.udp_listen);
        self.allocator.free(self.sip.tcp_listen);
        self.allocator.free(self.sip.domain);
        self.allocator.free(self.sip.realm);
        self.allocator.free(self.sip.contact_uri);
        freeSipCredentials(self.allocator, self.sip.credentials);
        self.allocator.free(self.gb28181.platform_id);
        freeOnvifConfig(self.allocator, &self.onvif);
        freeSrtStreams(self.allocator, self.srt.streams);
        self.* = undefined;
    }
};

const Document = struct {
    schema_version: u32 = schema_version,
    server: ServerConfig = .{},
    control: ControlConfig = .{},
    audit: AuditConfig = .{},
    metrics_history: MetricsHistoryConfig = .{},
    srt: SrtConfig = .{},
    webrtc: WebRtcConfig = .{},
    turn: TurnConfig = .{},
    turn_server: TurnServerConfig = .{},
    sip: SipConfig = .{},
    gb28181: Gb28181Config = .{},
    onvif: OnvifConfig = .{},
    limits: LimitsConfig = .{},
};

pub fn parse(allocator: std.mem.Allocator, text: []const u8) (std.mem.Allocator.Error || error{InvalidConfig})!Config {
    const parsed = std.json.parseFromSlice(Document, allocator, text, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    defer parsed.deinit();
    const document = parsed.value;
    try validate(&document);

    var config: Config = .{ .allocator = allocator };
    config.server.id = &.{};
    config.server.data_dir = &.{};
    config.control.listen = &.{};
    config.control.auth_token = &.{};
    config.metrics_history.path = &.{};
    config.metrics_history.backup_path = &.{};
    config.srt.listen = &.{};
    config.srt.cookie_secret = &.{};
    config.srt.encryption_cipher = &.{};
    config.srt.encryption_passphrase = &.{};
    config.srt.track_kind = &.{};
    config.srt.codec = &.{};
    config.srt.payload_format = &.{};
    config.srt.streams = &.{};
    config.webrtc.listen = &.{};
    config.webrtc.candidate_address = &.{};
    config.webrtc.track_kind = &.{};
    config.webrtc.codec = &.{};
    config.webrtc.payload_format = &.{};
    config.webrtc.certificate_der_hex = &.{};
    config.webrtc.private_key_hex = &.{};
    config.turn.server = &.{};
    config.turn.bind = &.{};
    config.turn.address_family = &.{};
    config.turn.additional_address_family = &.{};
    config.turn.username = &.{};
    config.turn.password = &.{};
    config.turn.realm = &.{};
    config.turn.nonce = &.{};
    config.turn.software = &.{};
    config.turn_server.listen = &.{};
    config.turn_server.tcp_listen = &.{};
    config.turn_server.realm = &.{};
    config.turn_server.nonce = &.{};
    config.turn_server.software = &.{};
    config.turn_server.credentials = &.{};
    config.turn_server.ipv4_relay_address = &.{};
    config.turn_server.ipv6_relay_address = &.{};
    config.turn_server.reservation_token_key_hex = &.{};
    config.sip.udp_listen = &.{};
    config.sip.tcp_listen = &.{};
    config.sip.domain = &.{};
    config.sip.realm = &.{};
    config.sip.contact_uri = &.{};
    config.sip.credentials = &.{};
    config.gb28181.platform_id = &.{};
    config.onvif.http_listen = &.{};
    config.onvif.advertised_host = &.{};
    config.onvif.discovery_listen = &.{};
    config.onvif.discovery_group = &.{};
    config.onvif.device_uuid = &.{};
    config.onvif.device_name = &.{};
    config.onvif.stream_uri = &.{};
    config.onvif.profile_token = &.{};
    config.onvif.profile_name = &.{};
    config.onvif.username = &.{};
    config.onvif.password = &.{};
    config.onvif.realm = &.{};
    errdefer config.deinit();
    config.schema_version = document.schema_version;
    config.server.id = try allocator.dupe(u8, document.server.id);
    config.server.data_dir = try allocator.dupe(u8, document.server.data_dir);
    config.control.listen = try allocator.dupe(u8, document.control.listen);
    config.control.auth_token = try allocator.dupe(u8, document.control.auth_token);
    config.control.allow_shutdown = document.control.allow_shutdown;
    config.audit = document.audit;
    const metrics_history_path = try allocator.dupe(u8, document.metrics_history.path);
    errdefer allocator.free(metrics_history_path);
    const metrics_history_backup_path = try allocator.dupe(
        u8,
        document.metrics_history.backup_path,
    );
    config.metrics_history = document.metrics_history;
    config.metrics_history.path = metrics_history_path;
    config.metrics_history.backup_path = metrics_history_backup_path;
    const srt_listen = try allocator.dupe(u8, document.srt.listen);
    errdefer allocator.free(srt_listen);
    const srt_cookie_secret = try allocator.dupe(u8, document.srt.cookie_secret);
    errdefer allocator.free(srt_cookie_secret);
    const srt_encryption_cipher = try allocator.dupe(
        u8,
        document.srt.encryption_cipher,
    );
    errdefer allocator.free(srt_encryption_cipher);
    const srt_encryption_passphrase = try allocator.dupe(
        u8,
        document.srt.encryption_passphrase,
    );
    errdefer freeSecretBytes(allocator, srt_encryption_passphrase);
    const srt_track_kind = try allocator.dupe(u8, document.srt.track_kind);
    errdefer allocator.free(srt_track_kind);
    const srt_codec = try allocator.dupe(u8, document.srt.codec);
    errdefer allocator.free(srt_codec);
    const srt_payload_format = try allocator.dupe(u8, document.srt.payload_format);
    const srt_streams = try dupeSrtStreams(allocator, document.srt.streams);
    config.srt = document.srt;
    config.srt.listen = srt_listen;
    config.srt.cookie_secret = srt_cookie_secret;
    config.srt.encryption_cipher = srt_encryption_cipher;
    config.srt.encryption_passphrase = srt_encryption_passphrase;
    config.srt.track_kind = srt_track_kind;
    config.srt.codec = srt_codec;
    config.srt.payload_format = srt_payload_format;
    config.srt.streams = srt_streams;
    const webrtc_listen = try allocator.dupe(u8, document.webrtc.listen);
    errdefer allocator.free(webrtc_listen);
    const webrtc_candidate_address = try allocator.dupe(
        u8,
        document.webrtc.candidate_address,
    );
    errdefer allocator.free(webrtc_candidate_address);
    const webrtc_track_kind = try allocator.dupe(u8, document.webrtc.track_kind);
    errdefer allocator.free(webrtc_track_kind);
    const webrtc_codec = try allocator.dupe(u8, document.webrtc.codec);
    errdefer allocator.free(webrtc_codec);
    const webrtc_payload_format = try allocator.dupe(u8, document.webrtc.payload_format);
    errdefer allocator.free(webrtc_payload_format);
    const webrtc_certificate_der_hex = try allocator.dupe(
        u8,
        document.webrtc.certificate_der_hex,
    );
    errdefer allocator.free(webrtc_certificate_der_hex);
    const webrtc_private_key_hex = try allocator.dupe(
        u8,
        document.webrtc.private_key_hex,
    );
    config.webrtc = document.webrtc;
    config.webrtc.listen = webrtc_listen;
    config.webrtc.candidate_address = webrtc_candidate_address;
    config.webrtc.track_kind = webrtc_track_kind;
    config.webrtc.codec = webrtc_codec;
    config.webrtc.payload_format = webrtc_payload_format;
    config.webrtc.certificate_der_hex = webrtc_certificate_der_hex;
    config.webrtc.private_key_hex = webrtc_private_key_hex;
    const turn_server = try allocator.dupe(u8, document.turn.server);
    errdefer allocator.free(turn_server);
    const turn_bind = try allocator.dupe(u8, document.turn.bind);
    errdefer allocator.free(turn_bind);
    const turn_address_family = try allocator.dupe(
        u8,
        document.turn.address_family,
    );
    errdefer allocator.free(turn_address_family);
    const turn_additional_address_family = try allocator.dupe(
        u8,
        document.turn.additional_address_family,
    );
    errdefer allocator.free(turn_additional_address_family);
    const turn_username = try allocator.dupe(u8, document.turn.username);
    errdefer allocator.free(turn_username);
    const turn_password = try allocator.dupe(u8, document.turn.password);
    errdefer {
        if (turn_password.len != 0) {
            std.crypto.secureZero(u8, @constCast(turn_password));
        }
        allocator.free(turn_password);
    }
    const turn_realm = try allocator.dupe(u8, document.turn.realm);
    errdefer allocator.free(turn_realm);
    const turn_nonce = try allocator.dupe(u8, document.turn.nonce);
    errdefer allocator.free(turn_nonce);
    const turn_software = try allocator.dupe(u8, document.turn.software);
    config.turn = document.turn;
    config.turn.server = turn_server;
    config.turn.bind = turn_bind;
    config.turn.address_family = turn_address_family;
    config.turn.additional_address_family = turn_additional_address_family;
    config.turn.username = turn_username;
    config.turn.password = turn_password;
    config.turn.realm = turn_realm;
    config.turn.nonce = turn_nonce;
    config.turn.software = turn_software;
    const turn_server_listen = try allocator.dupe(
        u8,
        document.turn_server.listen,
    );
    errdefer allocator.free(turn_server_listen);
    const turn_server_realm = try allocator.dupe(
        u8,
        document.turn_server.realm,
    );
    errdefer allocator.free(turn_server_realm);
    const turn_server_tcp_listen = try allocator.dupe(
        u8,
        document.turn_server.tcp_listen,
    );
    errdefer allocator.free(turn_server_tcp_listen);
    const turn_server_nonce = try allocator.dupe(
        u8,
        document.turn_server.nonce,
    );
    errdefer freeSecretBytes(allocator, turn_server_nonce);
    const turn_server_software = try allocator.dupe(
        u8,
        document.turn_server.software,
    );
    errdefer allocator.free(turn_server_software);
    const turn_server_credentials = try dupeTurnServerCredentials(
        allocator,
        document.turn_server.credentials,
    );
    errdefer freeTurnServerCredentials(allocator, turn_server_credentials);
    const turn_server_ipv4_relay_address = try allocator.dupe(
        u8,
        document.turn_server.ipv4_relay_address,
    );
    errdefer allocator.free(turn_server_ipv4_relay_address);
    const turn_server_ipv6_relay_address = try allocator.dupe(
        u8,
        document.turn_server.ipv6_relay_address,
    );
    errdefer allocator.free(turn_server_ipv6_relay_address);
    const turn_server_reservation_token_key_hex = try allocator.dupe(
        u8,
        document.turn_server.reservation_token_key_hex,
    );
    errdefer freeSecretBytes(
        allocator,
        turn_server_reservation_token_key_hex,
    );
    config.turn_server = document.turn_server;
    config.turn_server.listen = turn_server_listen;
    config.turn_server.tcp_listen = turn_server_tcp_listen;
    config.turn_server.realm = turn_server_realm;
    config.turn_server.nonce = turn_server_nonce;
    config.turn_server.software = turn_server_software;
    config.turn_server.credentials = turn_server_credentials;
    config.turn_server.ipv4_relay_address = turn_server_ipv4_relay_address;
    config.turn_server.ipv6_relay_address = turn_server_ipv6_relay_address;
    config.turn_server.reservation_token_key_hex =
        turn_server_reservation_token_key_hex;
    const sip_udp_listen = try allocator.dupe(u8, document.sip.udp_listen);
    errdefer allocator.free(sip_udp_listen);
    const sip_tcp_listen = try allocator.dupe(u8, document.sip.tcp_listen);
    errdefer allocator.free(sip_tcp_listen);
    const sip_domain = try allocator.dupe(u8, document.sip.domain);
    errdefer allocator.free(sip_domain);
    const sip_realm = try allocator.dupe(u8, document.sip.realm);
    errdefer allocator.free(sip_realm);
    const sip_contact_uri = try allocator.dupe(
        u8,
        document.sip.contact_uri,
    );
    errdefer allocator.free(sip_contact_uri);
    const sip_credentials = try dupeSipCredentials(
        allocator,
        document.sip.credentials,
    );
    errdefer freeSipCredentials(allocator, sip_credentials);
    config.sip = document.sip;
    config.sip.udp_listen = sip_udp_listen;
    config.sip.tcp_listen = sip_tcp_listen;
    config.sip.domain = sip_domain;
    config.sip.realm = sip_realm;
    config.sip.contact_uri = sip_contact_uri;
    config.sip.credentials = sip_credentials;
    const gb28181_platform_id = try allocator.dupe(
        u8,
        document.gb28181.platform_id,
    );
    errdefer allocator.free(gb28181_platform_id);
    config.gb28181 = document.gb28181;
    config.gb28181.platform_id = gb28181_platform_id;
    config.onvif = try dupeOnvifConfig(allocator, document.onvif);
    config.limits = document.limits;
    return config;
}

fn dupeOnvifConfig(
    allocator: std.mem.Allocator,
    source: OnvifConfig,
) std.mem.Allocator.Error!OnvifConfig {
    var result: OnvifConfig = source;
    result.http_listen = &.{};
    result.advertised_host = &.{};
    result.discovery_listen = &.{};
    result.discovery_group = &.{};
    result.device_uuid = &.{};
    result.device_name = &.{};
    result.stream_uri = &.{};
    result.profile_token = &.{};
    result.profile_name = &.{};
    result.username = &.{};
    result.password = &.{};
    result.realm = &.{};
    errdefer freeOnvifConfig(allocator, &result);
    result.http_listen = try allocator.dupe(u8, source.http_listen);
    result.advertised_host = try allocator.dupe(u8, source.advertised_host);
    result.discovery_listen = try allocator.dupe(u8, source.discovery_listen);
    result.discovery_group = try allocator.dupe(u8, source.discovery_group);
    result.device_uuid = try allocator.dupe(u8, source.device_uuid);
    result.device_name = try allocator.dupe(u8, source.device_name);
    result.stream_uri = try allocator.dupe(u8, source.stream_uri);
    result.profile_token = try allocator.dupe(u8, source.profile_token);
    result.profile_name = try allocator.dupe(u8, source.profile_name);
    result.username = try allocator.dupe(u8, source.username);
    result.password = try allocator.dupe(u8, source.password);
    result.realm = try allocator.dupe(u8, source.realm);
    return result;
}

fn freeOnvifConfig(
    allocator: std.mem.Allocator,
    config: *OnvifConfig,
) void {
    if (config.http_listen.len != 0) allocator.free(config.http_listen);
    if (config.advertised_host.len != 0) {
        allocator.free(config.advertised_host);
    }
    if (config.discovery_listen.len != 0) {
        allocator.free(config.discovery_listen);
    }
    if (config.discovery_group.len != 0) {
        allocator.free(config.discovery_group);
    }
    if (config.device_uuid.len != 0) allocator.free(config.device_uuid);
    if (config.device_name.len != 0) allocator.free(config.device_name);
    if (config.stream_uri.len != 0) allocator.free(config.stream_uri);
    if (config.profile_token.len != 0) allocator.free(config.profile_token);
    if (config.profile_name.len != 0) allocator.free(config.profile_name);
    if (config.username.len != 0) allocator.free(config.username);
    if (config.password.len != 0) {
        freeSecretBytes(allocator, config.password);
    }
    if (config.realm.len != 0) allocator.free(config.realm);
    config.* = undefined;
}

fn dupeTurnServerCredentials(
    allocator: std.mem.Allocator,
    source: []const TurnServerCredential,
) std.mem.Allocator.Error![]TurnServerCredential {
    const credentials = try allocator.alloc(TurnServerCredential, source.len);
    var copied: usize = 0;
    errdefer {
        freeTurnServerCredentials(allocator, credentials[0..copied]);
        allocator.free(credentials);
    }
    for (source) |credential| {
        const username = try allocator.dupe(u8, credential.username);
        errdefer allocator.free(username);
        const password = try allocator.dupe(u8, credential.password);
        errdefer freeSecretBytes(allocator, password);
        credentials[copied] = .{
            .username = username,
            .password = password,
        };
        copied += 1;
    }
    return credentials;
}

fn freeTurnServerCredentials(
    allocator: std.mem.Allocator,
    credentials: []TurnServerCredential,
) void {
    for (credentials) |credential| {
        if (credential.username.len != 0) {
            allocator.free(credential.username);
        }
        freeSecretBytes(allocator, credential.password);
    }
    if (credentials.len != 0) allocator.free(credentials);
}

fn dupeSipCredentials(
    allocator: std.mem.Allocator,
    source: []const SipCredential,
) std.mem.Allocator.Error![]SipCredential {
    const credentials = try allocator.alloc(SipCredential, source.len);
    var copied: usize = 0;
    errdefer {
        freeSipCredentials(allocator, credentials[0..copied]);
        allocator.free(credentials);
    }
    for (source) |credential| {
        const username = try allocator.dupe(u8, credential.username);
        errdefer allocator.free(username);
        const password = try allocator.dupe(u8, credential.password);
        errdefer freeSecretBytes(allocator, password);
        credentials[copied] = .{
            .username = username,
            .password = password,
        };
        copied += 1;
    }
    return credentials;
}

fn freeSipCredentials(
    allocator: std.mem.Allocator,
    credentials: []SipCredential,
) void {
    for (credentials) |credential| {
        if (credential.username.len != 0) {
            allocator.free(credential.username);
        }
        freeSecretBytes(allocator, credential.password);
    }
    if (credentials.len != 0) allocator.free(credentials);
}

fn freeSecretBytes(allocator: std.mem.Allocator, bytes: []const u8) void {
    if (bytes.len != 0) {
        std.crypto.secureZero(u8, @constCast(bytes));
    }
    allocator.free(bytes);
}

fn dupeSrtStreams(
    allocator: std.mem.Allocator,
    source: []const SrtStreamConfig,
) std.mem.Allocator.Error![]SrtStreamConfig {
    const streams = try allocator.alloc(SrtStreamConfig, source.len);
    var copied: usize = 0;
    errdefer {
        for (streams[0..copied]) |stream| {
            if (stream.tenant.len != 0) allocator.free(stream.tenant);
            if (stream.namespace.len != 0) allocator.free(stream.namespace);
            if (stream.stream_id.len != 0) allocator.free(stream.stream_id);
        }
        allocator.free(streams);
    }
    for (source) |stream| {
        streams[copied] = .{
            .tenant = try allocator.dupe(u8, stream.tenant),
            .namespace = try allocator.dupe(u8, stream.namespace),
            .stream_id = try allocator.dupe(u8, stream.stream_id),
        };
        copied += 1;
    }
    return streams;
}

fn freeSrtStreams(allocator: std.mem.Allocator, streams: []SrtStreamConfig) void {
    for (streams) |stream| {
        if (stream.tenant.len != 0) allocator.free(stream.tenant);
        if (stream.namespace.len != 0) allocator.free(stream.namespace);
        if (stream.stream_id.len != 0) allocator.free(stream.stream_id);
    }
    if (streams.len != 0) allocator.free(streams);
}

fn validateSrtStreamComponent(component: []const u8) error{InvalidConfig}!void {
    if (component.len == 0 or component.len > 255) return error.InvalidConfig;
    for (component) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-' or byte == '_' or byte == '.';
        if (!allowed) return error.InvalidConfig;
    }
}

fn validateHexText(text: []const u8, maximum_chars: usize) error{InvalidConfig}!void {
    if (text.len == 0 or text.len > maximum_chars or text.len % 2 != 0) {
        return error.InvalidConfig;
    }
    for (text) |byte| {
        const allowed = (byte >= '0' and byte <= '9') or
            (byte >= 'a' and byte <= 'f') or
            (byte >= 'A' and byte <= 'F');
        if (!allowed) return error.InvalidConfig;
    }
}

fn validate(config: *const Document) error{InvalidConfig}!void {
    if (config.schema_version != schema_version) return error.InvalidConfig;
    if (config.server.id.len == 0) return error.InvalidConfig;
    if (std.mem.indexOfScalar(u8, config.server.id, '/') != null) return error.InvalidConfig;
    if (config.control.listen.len == 0) return error.InvalidConfig;
    const last_colon = std.mem.lastIndexOfScalar(u8, config.control.listen, ':') orelse
        return error.InvalidConfig;
    if (last_colon == config.control.listen.len - 1) return error.InvalidConfig;
    _ = std.fmt.parseInt(u16, config.control.listen[last_colon + 1 ..], 10) catch return error.InvalidConfig;
    if (config.control.enabled and config.control.auth_token.len < 16) return error.InvalidConfig;
    if (config.audit.max_records == 0) return error.InvalidConfig;
    if (config.metrics_history.enabled) {
        if (config.metrics_history.path.len == 0) return error.InvalidConfig;
        if (config.metrics_history.backup_generations > 16) return error.InvalidConfig;
        if (config.metrics_history.max_snapshots == 0 or
            config.metrics_history.max_snapshots > 65_536) return error.InvalidConfig;
        if (config.metrics_history.max_metrics_per_snapshot == 0 or
            config.metrics_history.max_metrics_per_snapshot > 4_096)
        {
            return error.InvalidConfig;
        }
        if (config.metrics_history.max_snapshot_bytes < 32 or
            config.metrics_history.max_snapshot_bytes > 16 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.metrics_history.max_file_bytes < 32) return error.InvalidConfig;
        if (config.metrics_history.save_interval_seconds == 0 or
            config.metrics_history.retry_interval_seconds == 0)
        {
            return error.InvalidConfig;
        }
        if (config.metrics_history.retry_interval_seconds >
            config.metrics_history.save_interval_seconds)
        {
            return error.InvalidConfig;
        }
        if (config.metrics_history.warning_capacity_percent == 0 or
            config.metrics_history.warning_capacity_percent >=
                config.metrics_history.critical_capacity_percent or
            config.metrics_history.critical_capacity_percent > 100)
        {
            return error.InvalidConfig;
        }
    }
    if (config.srt.enabled) {
        if (config.srt.listen.len == 0) return error.InvalidConfig;
        if (config.srt.socket_id == 0) return error.InvalidConfig;
        if (config.srt.cookie_secret.len == 0 or
            config.srt.cookie_secret.len > 64) return error.InvalidConfig;
        const encryption_enabled = config.srt.encryption_passphrase.len != 0;
        const cipher_is_none = std.mem.eql(
            u8,
            config.srt.encryption_cipher,
            "none",
        );
        if (!cipher_is_none and
            !std.mem.eql(u8, config.srt.encryption_cipher, "aes_128") and
            !std.mem.eql(u8, config.srt.encryption_cipher, "aes_256"))
        {
            return error.InvalidConfig;
        }
        if (encryption_enabled != !cipher_is_none) return error.InvalidConfig;
        if (config.srt.encryption_passphrase.len >
            128)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_transmission_unit < 44 or
            config.srt.maximum_transmission_unit > 1_500)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_flow_window == 0 or
            config.srt.maximum_flow_window > 65_535)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_sessions == 0 or
            config.srt.maximum_sessions > 1_024) return error.InvalidConfig;
        if (config.srt.maximum_subscriber_frames == 0 or
            config.srt.maximum_subscriber_frames > 16_384)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_gop_cache_frames > 16_384) return error.InvalidConfig;
        if (config.srt.maximum_gop_cache_bytes > 256 * 1024 * 1024) {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_subscriber_payload_bytes == 0 or
            config.srt.maximum_subscriber_payload_bytes > 256 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_subscriber_packets_per_poll == 0 or
            config.srt.maximum_subscriber_packets_per_poll > 1_024)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_subscriber_bytes_per_poll < 1_500 or
            config.srt.maximum_subscriber_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_total_subscriber_packets_per_poll == 0 or
            config.srt.maximum_total_subscriber_packets_per_poll > 65_536)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_total_subscriber_bytes_per_poll < 1_500 or
            config.srt.maximum_total_subscriber_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.srt.maximum_retransmission_bytes_per_poll < 1_500 or
            config.srt.maximum_retransmission_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.srt.delivery_delay_us == 0 or
            config.srt.delivery_delay_us > 60_000_000) return error.InvalidConfig;
        if (config.srt.gap_abandonment_timeout_us > 60_000_000) return error.InvalidConfig;
        if (config.srt.peer_timeout_ms == 0) return error.InvalidConfig;
        if (config.srt.receive_batch_max == 0 or
            config.srt.receive_batch_max > 256) return error.InvalidConfig;
        if (config.srt.track_id == 0 or config.srt.clock_rate == 0) {
            return error.InvalidConfig;
        }
        if (config.srt.track_kind.len == 0 or config.srt.codec.len == 0 or
            config.srt.payload_format.len == 0) return error.InvalidConfig;
        if (config.srt.initial_sequence >= srt_sequence_modulus) return error.InvalidConfig;
    }
    if (config.srt.streams.len > config.limits.max_streams) return error.InvalidConfig;
    for (config.srt.streams) |stream| {
        try validateSrtStreamComponent(stream.tenant);
        try validateSrtStreamComponent(stream.namespace);
        try validateSrtStreamComponent(stream.stream_id);
    }
    for (config.srt.streams, 0..) |stream, index| {
        var other = index + 1;
        while (other < config.srt.streams.len) : (other += 1) {
            const candidate = config.srt.streams[other];
            const duplicate = std.mem.eql(u8, stream.tenant, candidate.tenant) and
                std.mem.eql(u8, stream.namespace, candidate.namespace) and
                std.mem.eql(u8, stream.stream_id, candidate.stream_id);
            if (duplicate) return error.InvalidConfig;
        }
    }
    if (config.srt.streams.len != 0 and !config.srt.enabled) return error.InvalidConfig;
    if (config.webrtc.data_channel_enabled and !config.webrtc.enabled) {
        return error.InvalidConfig;
    }
    if (config.webrtc.enabled) {
        if (!config.control.enabled) return error.InvalidConfig;
        if (config.webrtc.listen.len == 0) return error.InvalidConfig;
        if (config.webrtc.candidate_address.len != 0) {
            _ = std.Io.net.IpAddress.parse(
                config.webrtc.candidate_address,
                0,
            ) catch return error.InvalidConfig;
        }
        if (config.webrtc.maximum_sessions == 0 or
            config.webrtc.maximum_sessions > 1_024) return error.InvalidConfig;
        if (config.webrtc.receive_batch_max == 0 or
            config.webrtc.receive_batch_max > 256) return error.InvalidConfig;
        if (config.webrtc.peer_timeout_ms == 0) return error.InvalidConfig;
        if (config.webrtc.track_id == 0 or
            config.webrtc.payload_type == 0 or
            config.webrtc.clock_rate == 0) return error.InvalidConfig;
        if (config.webrtc.track_kind.len == 0 or
            config.webrtc.codec.len == 0 or
            config.webrtc.payload_format.len == 0) return error.InvalidConfig;
        try validateHexText(config.webrtc.certificate_der_hex, 131_072);
        try validateHexText(config.webrtc.private_key_hex, 64);
        if (config.webrtc.private_key_hex.len != 64) return error.InvalidConfig;
        if (config.webrtc.data_channel_sctp_port == 0) return error.InvalidConfig;
        if (config.webrtc.data_channel_max_message_size == 0 or
            config.webrtc.data_channel_max_message_size > 4 * 1024 * 1024)
        {
            return error.InvalidConfig;
        }
        if (config.webrtc.data_channel_maximum_channels == 0 or
            config.webrtc.data_channel_maximum_channels > 256)
        {
            return error.InvalidConfig;
        }
        if (config.webrtc.data_channel_retransmission_timeout_ms == 0 or
            config.webrtc.data_channel_retransmission_timeout_ms > 60_000)
        {
            return error.InvalidConfig;
        }
        if (config.webrtc.data_channel_maximum_retransmits > 16) {
            return error.InvalidConfig;
        }
    }
    if (config.turn.enabled) {
        const server = std.Io.net.IpAddress.parseLiteral(config.turn.server) catch
            return error.InvalidConfig;
        if (server.getPort() == 0) return error.InvalidConfig;
        const server_unspecified = switch (server) {
            .ip4 => |value| value.bytes[0] == 0 and
                value.bytes[1] == 0 and
                value.bytes[2] == 0 and
                value.bytes[3] == 0,
            .ip6 => |value| blk: {
                for (value.bytes) |byte| {
                    if (byte != 0) break :blk false;
                }
                break :blk true;
            },
        };
        if (server_unspecified) return error.InvalidConfig;
        if (config.turn.bind.len != 0) {
            _ = std.Io.net.IpAddress.parseLiteral(config.turn.bind) catch
                return error.InvalidConfig;
        }
        if (config.turn.address_family.len != 0 and
            !std.mem.eql(u8, config.turn.address_family, "ipv4") and
            !std.mem.eql(u8, config.turn.address_family, "ipv6"))
        {
            return error.InvalidConfig;
        }
        if (config.turn.additional_address_family.len != 0 and
            !std.mem.eql(u8, config.turn.additional_address_family, "ipv6"))
        {
            return error.InvalidConfig;
        }
        if (config.turn.additional_address_family.len != 0 and
            config.turn.address_family.len != 0)
        {
            return error.InvalidConfig;
        }
        if (config.turn.username.len == 0 or config.turn.username.len > 512) {
            return error.InvalidConfig;
        }
        if (config.turn.password.len == 0 or config.turn.password.len > 1_024) {
            return error.InvalidConfig;
        }
        if (config.turn.realm.len > 256 or config.turn.nonce.len > 256) {
            return error.InvalidConfig;
        }
        if (config.turn.nonce.len != 0 and config.turn.realm.len == 0) {
            return error.InvalidConfig;
        }
        if (config.turn.software.len == 0 or config.turn.software.len > 128) {
            return error.InvalidConfig;
        }
        if (config.turn.requested_lifetime_seconds == 0 or
            config.turn.requested_lifetime_seconds > 3_600)
        {
            return error.InvalidConfig;
        }
        if (config.turn.initial_retry_ms == 0 or
            config.turn.initial_retry_ms > 60_000 or
            config.turn.maximum_retry_ms < config.turn.initial_retry_ms or
            config.turn.maximum_retry_ms > 60_000)
        {
            return error.InvalidConfig;
        }
        if (config.turn.maximum_retransmits == 0 or
            config.turn.maximum_retransmits > 32)
        {
            return error.InvalidConfig;
        }
        if (config.turn.max_inbox_messages == 0 or
            config.turn.max_inbox_messages > 1_024 or
            config.turn.maximum_permissions == 0 or
            config.turn.maximum_permissions > 1_024 or
            config.turn.maximum_channels == 0 or
            config.turn.maximum_channels > 1_024 or
            config.turn.maximum_transactions == 0 or
            config.turn.maximum_transactions > 256)
        {
            return error.InvalidConfig;
        }
    }
    if (config.turn_server.enabled) {
        try validateTurnServerConfig(&config.turn_server);
    }
    if (config.sip.enabled) {
        try validateSipConfig(&config.sip);
    }
    if (config.gb28181.enabled) {
        try validateGb28181Config(config);
    }
    if (config.onvif.enabled) {
        try validateOnvifConfig(&config.onvif);
    }
    if (config.limits.max_streams == 0) return error.InvalidConfig;
    if (config.limits.max_sessions_per_stream == 0) return error.InvalidConfig;
    if (config.limits.max_tracks_per_stream == 0) return error.InvalidConfig;
    if (config.limits.event_history == 0) return error.InvalidConfig;
    if (config.limits.max_http_body == 0) return error.InvalidConfig;
}

fn validateGb28181Config(config: *const Document) error{InvalidConfig}!void {
    if (!config.sip.enabled) return error.InvalidConfig;
    if (!isTwentyDigits(config.gb28181.platform_id)) {
        return error.InvalidConfig;
    }
    if (config.gb28181.keepalive_timeout_seconds == 0 or
        config.gb28181.keepalive_timeout_seconds > 3_600 or
        config.gb28181.maximum_devices == 0 or
        config.gb28181.maximum_devices > 65_536 or
        config.gb28181.maximum_catalog_items_per_device == 0 or
        config.gb28181.maximum_catalog_items_per_device > 8_192 or
        config.gb28181.maximum_field_bytes < 16 or
        config.gb28181.maximum_field_bytes > 1_024)
    {
        return error.InvalidConfig;
    }
}

fn validateOnvifConfig(config: *const OnvifConfig) error{InvalidConfig}!void {
    try validateOnvifListenAddress(config.http_listen);
    if (config.advertised_host.len == 0 or
        config.advertised_host.len > 253 or
        !isOnvifHost(config.advertised_host))
    {
        return error.InvalidConfig;
    }
    if (config.discovery_enabled) {
        try validateOnvifListenAddress(config.discovery_listen);
        if (config.discovery_group.len != 0) {
            const group = std.Io.net.IpAddress.parseLiteral(
                config.discovery_group,
            ) catch return error.InvalidConfig;
            if (group.getPort() == 0) return error.InvalidConfig;
            switch (group) {
                .ip4 => |value| {
                    if (value.bytes[0] < 224 or value.bytes[0] > 239) {
                        return error.InvalidConfig;
                    }
                },
                .ip6 => return error.InvalidConfig,
            }
            const listen = std.Io.net.IpAddress.parseLiteral(
                config.discovery_listen,
            ) catch return error.InvalidConfig;
            switch (listen) {
                .ip6 => return error.InvalidConfig,
                .ip4 => {},
            }
        }
    }
    if (!isOnvifUuidUrn(config.device_uuid)) {
        return error.InvalidConfig;
    }
    if (config.device_name.len == 0 or
        config.device_name.len > 128 or
        !isPrintableText(config.device_name) or
        config.profile_name.len == 0 or
        config.profile_name.len > 64 or
        !isPrintableText(config.profile_name))
    {
        return error.InvalidConfig;
    }
    if (config.stream_uri.len < 8 or
        config.stream_uri.len > 512 or
        !std.mem.startsWith(u8, config.stream_uri, "rtsp://") or
        !isOnvifUriText(config.stream_uri))
    {
        return error.InvalidConfig;
    }
    if (config.profile_token.len == 0 or
        config.profile_token.len > 64 or
        !isOnvifToken(config.profile_token))
    {
        return error.InvalidConfig;
    }
    if (config.width == 0 or config.width > 8_192 or
        config.height == 0 or config.height > 8_192 or
        config.frame_rate == 0 or config.frame_rate > 240 or
        config.bitrate_kbps == 0 or config.bitrate_kbps > 100_000 or
        config.gop_length == 0 or config.gop_length > 1_000)
    {
        return error.InvalidConfig;
    }
    if (config.username.len == 0 or
        config.username.len > 128 or
        config.password.len == 0 or
        config.password.len > 512 or
        config.realm.len == 0 or
        config.realm.len > 128 or
        !isPrintableText(config.username) or
        !isPrintableText(config.password) or
        !isPrintableText(config.realm) or
        std.mem.indexOfScalar(u8, config.realm, '"') != null or
        std.mem.indexOfScalar(u8, config.realm, '\\') != null)
    {
        return error.InvalidConfig;
    }
    if (config.nonce_ttl_seconds == 0 or
        config.nonce_ttl_seconds > 3_600 or
        config.replay_ttl_seconds == 0 or
        config.replay_ttl_seconds > 3_600 or
        config.maximum_nonces == 0 or
        config.maximum_nonces > 4_096 or
        config.maximum_replay_records == 0 or
        config.maximum_replay_records > 16_384 or
        config.maximum_message_bytes < 1_024 or
        config.maximum_message_bytes > 65_536)
    {
        return error.InvalidConfig;
    }
}

fn validateOnvifListenAddress(
    text: []const u8,
) error{InvalidConfig}!void {
    const address = std.Io.net.IpAddress.parseLiteral(text) catch
        return error.InvalidConfig;
    if (address.getPort() == 0) return error.InvalidConfig;
}

fn isOnvifHost(text: []const u8) bool {
    for (text) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '.' or byte == '-' or byte == ':';
        if (!allowed) return false;
    }
    return true;
}

fn isOnvifUuidUrn(text: []const u8) bool {
    if (text.len != 45 or !std.mem.startsWith(u8, text, "urn:uuid:")) {
        return false;
    }
    const value = text[9..];
    const hyphens = [_]usize{ 8, 13, 18, 23 };
    for (value, 0..) |byte, index| {
        if (std.mem.indexOfScalar(usize, &hyphens, index) != null) {
            if (byte != '-') return false;
        } else if (!std.ascii.isHex(byte)) {
            return false;
        }
    }
    return true;
}

fn isOnvifUriText(text: []const u8) bool {
    for (text) |byte| {
        if (byte <= 0x20 or byte >= 0x7f or
            byte == '<' or byte == '>' or byte == '"')
        {
            return false;
        }
    }
    return true;
}

fn isOnvifToken(text: []const u8) bool {
    for (text) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '_' or byte == '-' or byte == '.';
        if (!allowed) return false;
    }
    return true;
}

fn isTwentyDigits(value: []const u8) bool {
    if (value.len != 20) return false;
    for (value) |character| {
        if (!std.ascii.isDigit(character)) return false;
    }
    return true;
}

fn validateSipConfig(config: *const SipConfig) error{InvalidConfig}!void {
    if (config.udp_listen.len == 0 and config.tcp_listen.len == 0) {
        return error.InvalidConfig;
    }
    if (config.udp_listen.len != 0) {
        try validateSipListenAddress(config.udp_listen);
    }
    if (config.tcp_listen.len != 0) {
        try validateSipListenAddress(config.tcp_listen);
    }
    try validateSipDomain(config.domain);
    if (config.realm.len == 0 or config.realm.len > 128) {
        return error.InvalidConfig;
    }
    if (config.contact_uri.len != 0) {
        if (config.contact_uri.len > 512) return error.InvalidConfig;
        const has_sip = config.contact_uri.len >= 4 and
            std.ascii.eqlIgnoreCase(config.contact_uri[0..4], "sip:");
        if (!has_sip) return error.InvalidConfig;
    }
    if (config.credentials.len == 0 or
        config.credentials.len > sip_max_credentials)
    {
        return error.InvalidConfig;
    }
    for (config.credentials, 0..) |credential, index| {
        if (credential.username.len == 0 or
            credential.username.len > 128 or
            credential.password.len == 0 or
            credential.password.len > 512)
        {
            return error.InvalidConfig;
        }
        if (!isPrintableText(credential.username) or
            !isPrintableText(credential.password))
        {
            return error.InvalidConfig;
        }
        for (config.credentials[0..index]) |other| {
            if (std.mem.eql(u8, credential.username, other.username)) {
                return error.InvalidConfig;
            }
        }
    }
    if (config.nonce_ttl_seconds == 0 or
        config.nonce_ttl_seconds > 3_600)
    {
        return error.InvalidConfig;
    }
    if (config.minimum_expires_seconds == 0 or
        config.minimum_expires_seconds > 3_600 or
        config.default_expires_seconds < config.minimum_expires_seconds or
        config.maximum_expires_seconds < config.default_expires_seconds or
        config.maximum_expires_seconds > 86_400)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_bindings == 0 or
        config.maximum_bindings > 65_536 or
        config.maximum_bindings_per_aor == 0 or
        config.maximum_bindings_per_aor > config.maximum_bindings or
        config.maximum_bindings_per_aor > 1_024)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_transactions == 0 or
        config.maximum_transactions > 4_096 or
        config.maximum_dialogs == 0 or
        config.maximum_dialogs > 2_048 or
        config.maximum_nonces == 0 or
        config.maximum_nonces > 4_096 or
        config.maximum_replay_records == 0 or
        config.maximum_replay_records > 16_384 or
        config.maximum_messages > 1_024)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_message_size < 1_024 or
        config.maximum_message_size > 65_535 or
        config.maximum_tcp_connections == 0 or
        config.maximum_tcp_connections > 64)
    {
        return error.InvalidConfig;
    }
}

fn validateSipListenAddress(text: []const u8) error{InvalidConfig}!void {
    const address = std.Io.net.IpAddress.parseLiteral(text) catch
        return error.InvalidConfig;
    if (address.getPort() == 0) return error.InvalidConfig;
}

fn validateSipDomain(domain: []const u8) error{InvalidConfig}!void {
    if (domain.len == 0 or domain.len > 255) return error.InvalidConfig;
    if (!std.ascii.isAlphanumeric(domain[0]) or
        !std.ascii.isAlphanumeric(domain[domain.len - 1]))
    {
        return error.InvalidConfig;
    }
    for (domain) |character| {
        if (!std.ascii.isAlphanumeric(character) and
            character != '-' and character != '.')
        {
            return error.InvalidConfig;
        }
    }
}

fn isPrintableText(text: []const u8) bool {
    for (text) |character| {
        if (character < 0x20 or character == 0x7f) return false;
    }
    return std.unicode.utf8ValidateSlice(text);
}

fn validateTurnServerConfig(
    config: *const TurnServerConfig,
) error{InvalidConfig}!void {
    _ = std.Io.net.IpAddress.parseLiteral(config.listen) catch
        return error.InvalidConfig;
    if (config.tcp_listen.len != 0) {
        _ = std.Io.net.IpAddress.parseLiteral(
            config.tcp_listen,
        ) catch return error.InvalidConfig;
    }
    if (config.realm.len == 0 or config.realm.len > 256) {
        return error.InvalidConfig;
    }
    if (config.nonce.len > 256) return error.InvalidConfig;
    if (config.software.len == 0 or config.software.len > 128) {
        return error.InvalidConfig;
    }
    if (config.credentials.len == 0 or
        config.credentials.len > turn_server_max_credentials)
    {
        return error.InvalidConfig;
    }
    for (config.credentials, 0..) |credential, index| {
        if (credential.username.len == 0 or
            credential.username.len > 512 or
            credential.password.len == 0 or
            credential.password.len > 1_024)
        {
            return error.InvalidConfig;
        }
        for (config.credentials[0..index]) |other| {
            if (std.mem.eql(u8, credential.username, other.username)) {
                return error.InvalidConfig;
            }
        }
    }

    var family_count: usize = 0;
    if (config.ipv4_relay_address.len != 0) {
        try validateTurnRelayAddress(config.ipv4_relay_address, .ipv4);
        family_count += 1;
    }
    if (config.ipv6_relay_address.len != 0) {
        try validateTurnRelayAddress(config.ipv6_relay_address, .ipv6);
        family_count += 1;
    }
    if (family_count == 0 or
        config.relay_port_start < 1_024 or
        config.relay_port_start > config.relay_port_end)
    {
        return error.InvalidConfig;
    }
    const port_count =
        @as(usize, config.relay_port_end - config.relay_port_start) + 1;
    if (port_count * family_count > turn_server_max_relay_sockets) {
        return error.InvalidConfig;
    }
    if (config.default_lifetime_seconds == 0 or
        config.default_lifetime_seconds > config.maximum_lifetime_seconds or
        config.maximum_lifetime_seconds > 3_600)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_allocations == 0 or
        config.maximum_allocations > turn_server_max_allocations or
        config.maximum_allocations_per_user == 0 or
        config.maximum_allocations_per_user > turn_server_max_allocations)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_permissions_per_allocation == 0 or
        config.maximum_permissions_per_allocation > 1_024 or
        config.maximum_channels_per_allocation == 0 or
        config.maximum_channels_per_allocation > 1_024)
    {
        return error.InvalidConfig;
    }
    if (config.reservation_lifetime_seconds < 30 or
        config.reservation_lifetime_seconds > 300 or
        config.maximum_reservations == 0 or
        config.maximum_reservations > turn_server_max_allocations)
    {
        return error.InvalidConfig;
    }
    if (config.reservation_token_key_hex.len != 0) {
        if (config.reservation_token_key_hex.len != 32) {
            return error.InvalidConfig;
        }
        try validateHexText(config.reservation_token_key_hex, 32);
    }
    if (config.maximum_datagram_size == 0 or
        config.maximum_datagram_size > 65_535)
    {
        return error.InvalidConfig;
    }
    if (config.maximum_tcp_connections == 0 or
        config.maximum_tcp_connections > 64 or
        config.maximum_tcp_message_size < 20 or
        config.maximum_tcp_message_size > 65_540)
    {
        return error.InvalidConfig;
    }
}

const TurnRelayAddressFamily = enum {
    ipv4,
    ipv6,
};

fn validateTurnRelayAddress(
    text: []const u8,
    expected_family: TurnRelayAddressFamily,
) error{InvalidConfig}!void {
    const address = std.Io.net.IpAddress.parseLiteral(text) catch
        return error.InvalidConfig;
    if (address.getPort() != 0) return error.InvalidConfig;
    switch (expected_family) {
        .ipv4 => switch (address) {
            .ip4 => |ipv4| {
                if (std.mem.allEqual(u8, &ipv4.bytes, 0)) {
                    return error.InvalidConfig;
                }
            },
            .ip6 => return error.InvalidConfig,
        },
        .ipv6 => switch (address) {
            .ip6 => |ipv6| {
                if (std.mem.allEqual(u8, &ipv6.bytes, 0)) {
                    return error.InvalidConfig;
                }
            },
            .ip4 => return error.InvalidConfig,
        },
    }
}

pub const json_schema =
    \\{
    \\  "$schema": "https://json-schema.org/draft/2020-12/schema",
    \\  "title": "Rivulet Config",
    \\  "type": "object",
    \\  "required": ["server"],
    \\  "properties": {
    \\    "schema_version": {"type": "integer", "const": 1},
    \\    "server": {
    \\      "type": "object",
    \\      "required": ["id"],
    \\      "properties": {
    \\        "id": {"type": "string", "minLength": 1},
    \\        "data_dir": {"type": "string"}
    \\      }
    \\    },
    \\    "control": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean"},
    \\        "listen": {"type": "string"},
    \\        "auth_token": {"type": "string", "minLength": 16},
    \\        "allow_shutdown": {"type": "boolean", "default": false}
    \\      }
    \\    },
    \\    "audit": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": true},
    \\        "max_records": {"type": "integer", "minimum": 1}
    \\      }
    \\    },
    \\    "metrics_history": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "path": {"type": "string"},
    \\        "backup_path": {"type": "string"},
    \\        "backup_generations": {"type": "integer", "minimum": 0, "maximum": 16},
    \\        "max_snapshots": {"type": "integer", "minimum": 1, "maximum": 65536},
    \\        "max_metrics_per_snapshot": {"type": "integer", "minimum": 1, "maximum": 4096},
    \\        "max_snapshot_bytes": {"type": "integer", "minimum": 32, "maximum": 16777216},
    \\        "max_file_bytes": {"type": "integer", "minimum": 32},
    \\        "save_interval_seconds": {"type": "integer", "minimum": 1},
    \\        "retry_interval_seconds": {"type": "integer", "minimum": 1},
    \\        "save_on_start": {"type": "boolean", "default": false},
    \\        "warning_capacity_percent": {"type": "integer", "minimum": 1, "maximum": 99},
    \\        "critical_capacity_percent": {"type": "integer", "minimum": 2, "maximum": 100}
    \\      }
    \\    },
    \\    "srt": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "listen": {"type": "string"},
    \\        "socket_id": {"type": "integer", "minimum": 1},
    \\        "cookie_secret": {"type": "string", "minLength": 1, "maxLength": 64},
    \\        "encryption_cipher": {
    \\          "type": "string",
    \\          "enum": ["none", "aes_128", "aes_256"],
    \\          "default": "none"
    \\        },
    \\        "encryption_passphrase": {
    \\          "type": "string",
    \\          "maxLength": 128,
    \\          "default": ""
    \\        },
    \\        "maximum_transmission_unit": {"type": "integer", "minimum": 44, "maximum": 1500},
    \\        "maximum_flow_window": {"type": "integer", "minimum": 1, "maximum": 65535},
    \\        "maximum_sessions": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_subscriber_frames": {"type": "integer", "minimum": 1, "maximum": 16384},
    \\        "maximum_gop_cache_frames": {"type": "integer", "minimum": 0, "maximum": 16384},
    \\        "maximum_gop_cache_bytes": {"type": "integer", "minimum": 0, "maximum": 268435456},
    \\        "maximum_subscriber_payload_bytes": {"type": "integer", "minimum": 1},
    \\        "maximum_subscriber_packets_per_poll": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_subscriber_bytes_per_poll": {"type": "integer", "minimum": 1500},
    \\        "maximum_total_subscriber_packets_per_poll": {"type": "integer", "minimum": 1, "maximum": 65536},
    \\        "maximum_total_subscriber_bytes_per_poll": {"type": "integer", "minimum": 1500, "maximum": 67108864},
    \\        "maximum_retransmission_bytes_per_poll": {"type": "integer", "minimum": 1500, "maximum": 67108864},
    \\        "delivery_delay_us": {"type": "integer", "minimum": 1},
    \\        "gap_abandonment_timeout_us": {"type": "integer", "minimum": 0, "maximum": 60000000},
    \\        "peer_timeout_ms": {"type": "integer", "minimum": 1},
    \\        "receive_batch_max": {"type": "integer", "minimum": 1, "maximum": 256},
    \\        "track_id": {"type": "integer", "minimum": 1},
    \\        "track_kind": {"type": "string"},
    \\        "codec": {"type": "string"},
    \\        "payload_format": {"type": "string"},
    \\        "clock_rate": {"type": "integer", "minimum": 1},
    \\        "initial_sequence": {"type": "integer", "minimum": 1, "maximum": 2147483647},
    \\        "streams": {
    \\          "type": "array",
    \\          "maxItems": 1024,
    \\          "items": {
    \\            "type": "object",
    \\            "required": ["tenant", "namespace", "stream_id"],
    \\            "properties": {
    \\              "tenant": {"type": "string", "minLength": 1, "maxLength": 255, "pattern": "^[a-zA-Z0-9._-]+$"},
    \\              "namespace": {"type": "string", "minLength": 1, "maxLength": 255, "pattern": "^[a-zA-Z0-9._-]+$"},
    \\              "stream_id": {"type": "string", "minLength": 1, "maxLength": 255, "pattern": "^[a-zA-Z0-9._-]+$"}
    \\            }
    \\          }
    \\        }
    \\      }
    \\    },
    \\    "webrtc": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "listen": {"type": "string"},
    \\        "candidate_address": {"type": "string"},
    \\        "candidate_port": {"type": "integer", "minimum": 0, "maximum": 65535},
    \\        "maximum_sessions": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "data_channel_enabled": {"type": "boolean", "default": false},
    \\        "data_channel_sctp_port": {"type": "integer", "minimum": 1, "maximum": 65535},
    \\        "data_channel_max_message_size": {"type": "integer", "minimum": 1, "maximum": 4194304},
    \\        "data_channel_maximum_channels": {"type": "integer", "minimum": 1, "maximum": 256},
    \\        "data_channel_retransmission_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
    \\        "data_channel_maximum_retransmits": {"type": "integer", "minimum": 0, "maximum": 16},
    \\        "receive_batch_max": {"type": "integer", "minimum": 1, "maximum": 256},
    \\        "peer_timeout_ms": {"type": "integer", "minimum": 1},
    \\        "track_id": {"type": "integer", "minimum": 1},
    \\        "payload_type": {"type": "integer", "minimum": 1, "maximum": 127},
    \\        "track_kind": {"type": "string"},
    \\        "codec": {"type": "string"},
    \\        "payload_format": {"type": "string"},
    \\        "clock_rate": {"type": "integer", "minimum": 1},
    \\        "certificate_der_hex": {"type": "string"},
    \\        "private_key_hex": {"type": "string"}
    \\      }
    \\    },
    \\    "turn": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "server": {"type": "string"},
    \\        "bind": {"type": "string"},
    \\        "address_family": {"type": "string", "enum": ["", "ipv4", "ipv6"]},
    \\        "additional_address_family": {"type": "string", "enum": ["", "ipv6"]},
    \\        "username": {"type": "string"},
    \\        "password": {"type": "string"},
    \\        "realm": {"type": "string"},
    \\        "nonce": {"type": "string"},
    \\        "software": {"type": "string"},
    \\        "requested_lifetime_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
    \\        "dont_fragment": {"type": "boolean", "default": false},
    \\        "initial_retry_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
    \\        "maximum_retry_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
    \\        "maximum_retransmits": {"type": "integer", "minimum": 1, "maximum": 32},
    \\        "automatic_allocation_refresh": {"type": "boolean", "default": true},
    \\        "automatic_authentication_retry": {"type": "boolean", "default": true},
    \\        "max_inbox_messages": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_permissions": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_channels": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_transactions": {"type": "integer", "minimum": 1, "maximum": 256}
    \\      }
    \\    },
    \\    "turn_server": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "listen": {"type": "string"},
    \\        "realm": {"type": "string", "minLength": 1, "maxLength": 256},
    \\        "nonce": {"type": "string", "maxLength": 256},
    \\        "software": {"type": "string", "minLength": 1, "maxLength": 128},
    \\        "credentials": {
    \\          "type": "array",
    \\          "maxItems": 64,
    \\          "items": {
    \\            "type": "object",
    \\            "required": ["username", "password"],
    \\            "properties": {
    \\              "username": {"type": "string", "minLength": 1, "maxLength": 512},
    \\              "password": {"type": "string", "minLength": 1, "maxLength": 1024}
    \\            }
    \\          }
    \\        },
    \\        "ipv4_relay_address": {"type": "string"},
    \\        "ipv6_relay_address": {"type": "string"},
    \\        "relay_port_start": {"type": "integer", "minimum": 1024, "maximum": 65535},
    \\        "relay_port_end": {"type": "integer", "minimum": 1024, "maximum": 65535},
    \\        "default_lifetime_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
    \\        "maximum_lifetime_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
    \\        "maximum_allocations": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_allocations_per_user": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "maximum_permissions_per_allocation": {
    \\          "type": "integer", "minimum": 1, "maximum": 1024
    \\        },
    \\        "maximum_channels_per_allocation": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "reservation_lifetime_seconds": {"type": "integer", "minimum": 30, "maximum": 300},
    \\        "maximum_reservations": {"type": "integer", "minimum": 1, "maximum": 1024},
    \\        "reservation_token_key_hex": {"type": "string", "pattern": "^$|^[0-9a-fA-F]{32}$"},
    \\        "supports_dont_fragment": {"type": "boolean", "default": false},
    \\        "raw_icmp": {"type": "boolean", "default": false},
    \\        "maximum_datagram_size": {"type": "integer", "minimum": 1, "maximum": 65535},
    \\        "tcp_listen": {"type": "string", "default": ""},
    \\        "maximum_tcp_connections": {"type": "integer", "minimum": 1, "maximum": 64},
    \\        "maximum_tcp_message_size": {"type": "integer", "minimum": 20, "maximum": 65540}
    \\      }
    \\    },
    \\    "sip": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "udp_listen": {"type": "string"},
    \\        "tcp_listen": {"type": "string"},
    \\        "domain": {"type": "string", "minLength": 1, "maxLength": 255},
    \\        "realm": {"type": "string", "minLength": 1, "maxLength": 128},
    \\        "contact_uri": {"type": "string", "maxLength": 512},
    \\        "credentials": {
    \\          "type": "array",
    \\          "maxItems": 64,
    \\          "items": {
    \\            "type": "object",
    \\            "required": ["username", "password"],
    \\            "properties": {
    \\              "username": {"type": "string", "minLength": 1, "maxLength": 128},
    \\              "password": {"type": "string", "minLength": 1, "maxLength": 512}
    \\            }
    \\          }
    \\        },
    \\        "nonce_ttl_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 3600
    \\        },
    \\        "minimum_expires_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 3600
    \\        },
    \\        "default_expires_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 86400
    \\        },
    \\        "maximum_expires_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 86400
    \\        },
    \\        "maximum_bindings": {
    \\          "type": "integer", "minimum": 1, "maximum": 65536
    \\        },
    \\        "maximum_bindings_per_aor": {
    \\          "type": "integer", "minimum": 1, "maximum": 1024
    \\        },
    \\        "maximum_transactions": {
    \\          "type": "integer", "minimum": 1, "maximum": 4096
    \\        },
    \\        "maximum_dialogs": {
    \\          "type": "integer", "minimum": 1, "maximum": 2048
    \\        },
    \\        "maximum_nonces": {
    \\          "type": "integer", "minimum": 1, "maximum": 4096
    \\        },
    \\        "maximum_replay_records": {
    \\          "type": "integer", "minimum": 1, "maximum": 16384
    \\        },
    \\        "maximum_messages": {
    \\          "type": "integer", "minimum": 0, "maximum": 1024
    \\        },
    \\        "maximum_message_size": {
    \\          "type": "integer", "minimum": 1024, "maximum": 65535
    \\        },
    \\        "maximum_tcp_connections": {
    \\          "type": "integer", "minimum": 1, "maximum": 64
    \\        }
    \\      }
    \\    },
    \\    "gb28181": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "platform_id": {
    \\          "type": "string", "pattern": "^[0-9]{20}$"
    \\        },
    \\        "keepalive_timeout_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 3600
    \\        },
    \\        "maximum_devices": {
    \\          "type": "integer", "minimum": 1, "maximum": 65536
    \\        },
    \\        "maximum_catalog_items_per_device": {
    \\          "type": "integer", "minimum": 1, "maximum": 8192
    \\        },
    \\        "maximum_field_bytes": {
    \\          "type": "integer", "minimum": 16, "maximum": 1024
    \\        }
    \\      }
    \\    },
    \\    "onvif": {
    \\      "type": "object",
    \\      "properties": {
    \\        "enabled": {"type": "boolean", "default": false},
    \\        "http_listen": {"type": "string", "maxLength": 255},
    \\        "advertised_host": {
    \\          "type": "string", "minLength": 1, "maxLength": 253
    \\        },
    \\        "discovery_enabled": {"type": "boolean", "default": true},
    \\        "discovery_listen": {"type": "string", "maxLength": 255},
    \\        "discovery_group": {"type": "string", "maxLength": 255},
    \\        "device_uuid": {
    \\          "type": "string",
    \\          "pattern": "^urn:uuid:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"
    \\        },
    \\        "device_name": {
    \\          "type": "string", "minLength": 1, "maxLength": 128
    \\        },
    \\        "stream_uri": {
    \\          "type": "string", "maxLength": 512, "pattern": "^rtsp://"
    \\        },
    \\        "profile_token": {
    \\          "type": "string", "minLength": 1, "maxLength": 64,
    \\          "pattern": "^[A-Za-z0-9_.-]+$"
    \\        },
    \\        "profile_name": {
    \\          "type": "string", "minLength": 1, "maxLength": 64
    \\        },
    \\        "width": {"type": "integer", "minimum": 1, "maximum": 8192},
    \\        "height": {"type": "integer", "minimum": 1, "maximum": 8192},
    \\        "frame_rate": {"type": "integer", "minimum": 1, "maximum": 240},
    \\        "bitrate_kbps": {
    \\          "type": "integer", "minimum": 1, "maximum": 100000
    \\        },
    \\        "gop_length": {"type": "integer", "minimum": 1, "maximum": 1000},
    \\        "username": {"type": "string", "maxLength": 128},
    \\        "password": {"type": "string", "maxLength": 512},
    \\        "realm": {"type": "string", "minLength": 1, "maxLength": 128},
    \\        "nonce_ttl_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 3600
    \\        },
    \\        "replay_ttl_seconds": {
    \\          "type": "integer", "minimum": 1, "maximum": 3600
    \\        },
    \\        "maximum_nonces": {
    \\          "type": "integer", "minimum": 1, "maximum": 4096
    \\        },
    \\        "maximum_replay_records": {
    \\          "type": "integer", "minimum": 1, "maximum": 16384
    \\        },
    \\        "maximum_message_bytes": {
    \\          "type": "integer", "minimum": 1024, "maximum": 65536
    \\        }
    \\      }
    \\    },
    \\    "limits": {
    \\      "type": "object",
    \\      "properties": {
    \\        "max_streams": {"type": "integer", "minimum": 1},
    \\        "max_sessions_per_stream": {"type": "integer", "minimum": 1},
    \\        "max_tracks_per_stream": {"type": "integer", "minimum": 1},
    \\        "event_history": {"type": "integer", "minimum": 1},
    \\        "max_http_body": {"type": "integer", "minimum": 1}
    \\      }
    \\    }
    \\  }
    \\}
;

pub const example_json =
    \\{
    \\  "schema_version": 1,
    \\  "server": {"id": "rivulet-1", "data_dir": "./data"},
    \\  "control": {
    \\    "enabled": true,
    \\    "listen": "127.0.0.1:8600",
    \\    "auth_token": "change-this-local-token"
    \\  },
    \\  "audit": {"enabled": true, "max_records": 1024},
    \\  "metrics_history": {
    \\    "enabled": false,
    \\    "path": "./data/metrics-history.rvmh",
    \\    "backup_path": "./data/metrics-history.rvmh.bak",
    \\    "backup_generations": 2,
    \\    "max_snapshots": 64,
    \\    "max_metrics_per_snapshot": 1024,
    \\    "max_snapshot_bytes": 1048576,
    \\    "max_file_bytes": 67108864,
    \\    "save_interval_seconds": 30,
    \\    "retry_interval_seconds": 5,
    \\    "save_on_start": false,
    \\    "warning_capacity_percent": 80,
    \\    "critical_capacity_percent": 95
    \\  },
    \\  "srt": {
    \\    "enabled": true,
    \\    "listen": "[::]:9710",
    \\    "socket_id": 1397904384,
    \\    "cookie_secret": "change-this-srt-cookie-secret",
    \\    "encryption_cipher": "none",
    \\    "encryption_passphrase": "",
    \\    "maximum_transmission_unit": 1500,
    \\    "maximum_flow_window": 8192,
    \\    "maximum_sessions": 256,
    \\    "maximum_subscriber_frames": 1024,
    \\    "maximum_gop_cache_frames": 128,
    \\    "maximum_gop_cache_bytes": 16777216,
    \\    "maximum_subscriber_payload_bytes": 16777216,
    \\    "maximum_subscriber_packets_per_poll": 64,
    \\    "maximum_subscriber_bytes_per_poll": 262144,
    \\    "maximum_total_subscriber_packets_per_poll": 256,
    \\    "maximum_total_subscriber_bytes_per_poll": 1048576,
    \\    "maximum_retransmission_bytes_per_poll": 262144,
    \\    "delivery_delay_us": 120000,
    \\    "gap_abandonment_timeout_us": 200000,
    \\    "peer_timeout_ms": 30000,
    \\    "receive_batch_max": 16,
    \\    "track_id": 1,
    \\    "track_kind": "video",
    \\    "codec": "h264",
    \\    "payload_format": "annexb_elementary",
    \\    "clock_rate": 90000,
    \\    "initial_sequence": 1,
    \\    "streams": [
    \\      {"tenant": "acme", "namespace": "live", "stream_id": "news-1"}
    \\    ]
    \\  },
    \\  "webrtc": {
    \\    "enabled": false,
    \\    "listen": "[::]:9720",
    \\    "candidate_address": "",
    \\    "candidate_port": 0,
    \\    "maximum_sessions": 64,
    \\    "data_channel_enabled": false,
    \\    "data_channel_sctp_port": 5000,
    \\    "data_channel_max_message_size": 262144,
    \\    "data_channel_maximum_channels": 64,
    \\    "data_channel_retransmission_timeout_ms": 200,
    \\    "data_channel_maximum_retransmits": 5,
    \\    "receive_batch_max": 16,
    \\    "peer_timeout_ms": 30000,
    \\    "track_id": 1,
    \\    "payload_type": 96,
    \\    "track_kind": "video",
    \\    "codec": "h264",
    \\    "payload_format": "rtp_h264",
    \\    "clock_rate": 90000,
    \\    "certificate_der_hex": "",
    \\    "private_key_hex": ""
    \\  },
    \\  "turn": {
    \\    "enabled": false,
    \\    "server": "127.0.0.1:3478",
    \\    "bind": "",
    \\    "address_family": "",
    \\    "additional_address_family": "",
    \\    "username": "",
    \\    "password": "",
    \\    "realm": "",
    \\    "nonce": "",
    \\    "software": "Rivulet",
    \\    "requested_lifetime_seconds": 600,
    \\    "dont_fragment": false,
    \\    "initial_retry_ms": 500,
    \\    "maximum_retry_ms": 1600,
    \\    "maximum_retransmits": 7,
    \\    "automatic_allocation_refresh": true,
    \\    "automatic_authentication_retry": true,
    \\    "max_inbox_messages": 64,
    \\    "maximum_permissions": 32,
    \\    "maximum_channels": 16,
    \\    "maximum_transactions": 32
    \\  },
    \\  "turn_server": {
    \\    "enabled": false,
    \\    "listen": "127.0.0.1:3478",
    \\    "realm": "rivulet",
    \\    "nonce": "",
    \\    "software": "Rivulet TURN",
    \\    "credentials": [],
    \\    "ipv4_relay_address": "127.0.0.1",
    \\    "ipv6_relay_address": "",
    \\    "relay_port_start": 49152,
    \\    "relay_port_end": 49167,
    \\    "default_lifetime_seconds": 1200,
    \\    "maximum_lifetime_seconds": 3600,
    \\    "maximum_allocations": 64,
    \\    "maximum_allocations_per_user": 16,
    \\    "maximum_permissions_per_allocation": 32,
    \\    "maximum_channels_per_allocation": 16,
    \\    "reservation_lifetime_seconds": 30,
    \\    "maximum_reservations": 64,
    \\    "reservation_token_key_hex": "",
    \\    "supports_dont_fragment": false,
    \\    "raw_icmp": false,
    \\    "maximum_datagram_size": 65535,
    \\    "tcp_listen": "",
    \\    "maximum_tcp_connections": 16,
    \\    "maximum_tcp_message_size": 16384
    \\  },
    \\  "sip": {
    \\    "enabled": false,
    \\    "udp_listen": "127.0.0.1:5060",
    \\    "tcp_listen": "127.0.0.1:5060",
    \\    "domain": "rivulet.local",
    \\    "realm": "rivulet",
    \\    "contact_uri": "",
    \\    "credentials": [],
    \\    "nonce_ttl_seconds": 300,
    \\    "minimum_expires_seconds": 60,
    \\    "default_expires_seconds": 3600,
    \\    "maximum_expires_seconds": 86400,
    \\    "maximum_bindings": 1024,
    \\    "maximum_bindings_per_aor": 16,
    \\    "maximum_transactions": 256,
    \\    "maximum_dialogs": 128,
    \\    "maximum_nonces": 256,
    \\    "maximum_replay_records": 2048,
    \\    "maximum_messages": 64,
    \\    "maximum_message_size": 65535,
    \\    "maximum_tcp_connections": 32
    \\  },
    \\  "gb28181": {
    \\    "enabled": false,
    \\    "platform_id": "34020000002000000001",
    \\    "keepalive_timeout_seconds": 180,
    \\    "maximum_devices": 1024,
    \\    "maximum_catalog_items_per_device": 512,
    \\    "maximum_field_bytes": 256
    \\  },
    \\  "onvif": {
    \\    "enabled": false,
    \\    "http_listen": "127.0.0.1:8080",
    \\    "advertised_host": "127.0.0.1",
    \\    "discovery_enabled": true,
    \\    "discovery_listen": "0.0.0.0:3702",
    \\    "discovery_group": "239.255.255.250:3702",
    \\    "device_uuid": "urn:uuid:8f0b8f11-6d9b-4b2b-9d9e-6d1a2f3c4b5a",
    \\    "device_name": "Rivulet",
    \\    "stream_uri": "rtsp://127.0.0.1:8554/live",
    \\    "profile_token": "profile_main",
    \\    "profile_name": "Rivulet Main",
    \\    "width": 1920,
    \\    "height": 1080,
    \\    "frame_rate": 25,
    \\    "bitrate_kbps": 4096,
    \\    "gop_length": 50,
    \\    "username": "admin",
    \\    "password": "change-this-onvif-password",
    \\    "realm": "rivulet",
    \\    "nonce_ttl_seconds": 300,
    \\    "replay_ttl_seconds": 300,
    \\    "maximum_nonces": 256,
    \\    "maximum_replay_records": 2048,
    \\    "maximum_message_bytes": 65536
    \\  },
    \\  "limits": {
    \\    "max_streams": 1024,
    \\    "max_sessions_per_stream": 128,
    \\    "max_tracks_per_stream": 16,
    \\    "event_history": 1024,
    \\    "max_http_body": 65536
    \\  }
    \\}
;

test "parses a complete config and owns copied strings" {
    var config = try parse(std.testing.allocator, example_json);
    defer config.deinit();
    try std.testing.expectEqualStrings("rivulet-1", config.server.id);
    try std.testing.expect(config.control.enabled);
    try std.testing.expectEqual(@as(usize, 1024), config.limits.max_streams);
    try std.testing.expect(!config.metrics_history.enabled);
    try std.testing.expectEqual(@as(usize, 2), config.metrics_history.backup_generations);
    try std.testing.expect(config.srt.enabled);
    try std.testing.expectEqual(@as(usize, 1), config.srt.streams.len);
    try std.testing.expectEqualStrings("acme", config.srt.streams[0].tenant);
    try std.testing.expectEqualStrings("live", config.srt.streams[0].namespace);
    try std.testing.expectEqualStrings("news-1", config.srt.streams[0].stream_id);
    try std.testing.expect(!config.webrtc.data_channel_enabled);
    try std.testing.expectEqual(@as(u16, 5000), config.webrtc.data_channel_sctp_port);
    try std.testing.expectEqual(@as(u32, 262_144), config.webrtc.data_channel_max_message_size);
    try std.testing.expect(!config.turn.enabled);
    try std.testing.expectEqualStrings("Rivulet", config.turn.software);
    try std.testing.expectEqual(@as(u32, 600), config.turn.requested_lifetime_seconds);
    try std.testing.expect(!config.turn_server.enabled);
    try std.testing.expectEqualStrings("127.0.0.1:3478", config.turn_server.listen);
    try std.testing.expectEqualStrings("127.0.0.1", config.turn_server.ipv4_relay_address);
    try std.testing.expectEqual(@as(usize, 0), config.turn_server.credentials.len);
    try std.testing.expect(!config.sip.enabled);
    try std.testing.expectEqualStrings("rivulet.local", config.sip.domain);
    try std.testing.expectEqual(@as(usize, 0), config.sip.credentials.len);
    try std.testing.expect(!config.gb28181.enabled);
    try std.testing.expectEqualStrings(
        "34020000002000000001",
        config.gb28181.platform_id,
    );
    try std.testing.expectEqual(
        @as(u32, 180),
        config.gb28181.keepalive_timeout_seconds,
    );
    try std.testing.expect(!config.onvif.enabled);
    try std.testing.expectEqualStrings(
        "127.0.0.1:8080",
        config.onvif.http_listen,
    );
    try std.testing.expectEqual(
        @as(u32, 300),
        config.onvif.nonce_ttl_seconds,
    );
    try std.testing.expectEqual(
        @as(usize, 2_048),
        config.onvif.maximum_replay_records,
    );
}

test "applies defaults and rejects unsafe or stale schemas" {
    var config = try parse(std.testing.allocator,
        \\{"server":{"id":"rivulet-2"},"control":{"enabled":false}}
    );
    defer config.deinit();
    try std.testing.expectEqualStrings("./data", config.server.data_dir);
    try std.testing.expectEqual(LimitsConfig{}, config.limits);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"schema_version":2,"server":{"id":"x"},"control":{"enabled":false}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"auth_token":"short"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"metrics_history":{"enabled":true,"save_interval_seconds":1,"retry_interval_seconds":2}}
    ));
}

test "parses enabled metric history persistence settings" {
    var config = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-history"},
        \\  "control":{"enabled":false},
        \\  "metrics_history":{
        \\    "enabled":true,
        \\    "path":"cache/metrics.rvmh",
        \\    "backup_path":"cache/metrics.rvmh.bak",
        \\    "backup_generations":4,
        \\    "max_snapshots":32,
        \\    "save_interval_seconds":60,
        \\    "retry_interval_seconds":10
        \\  }
        \\}
    );
    defer config.deinit();
    try std.testing.expect(config.metrics_history.enabled);
    try std.testing.expectEqualStrings("cache/metrics.rvmh", config.metrics_history.path);
    try std.testing.expectEqual(@as(usize, 4), config.metrics_history.backup_generations);
    try std.testing.expectEqual(@as(u64, 60), config.metrics_history.save_interval_seconds);
    try std.testing.expectEqual(@as(u8, 80), config.metrics_history.warning_capacity_percent);
    try std.testing.expectEqual(@as(u8, 95), config.metrics_history.critical_capacity_percent);
}

test "validates configured SRT streams" {
    const base =
        \\{
        \\  "server":{"id":"rivulet-srt"},
        \\  "control":{"enabled":false},
        \\  "srt":{"enabled":true,"streams":[
        \\    {"tenant":"acme","namespace":"live","stream_id":"news-1"}
        \\  ]}
        \\}
    ;
    var config = try parse(std.testing.allocator, base);
    defer config.deinit();
    try std.testing.expectEqual(@as(usize, 1), config.srt.streams.len);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{"enabled":false,"streams":[
        \\  {"tenant":"acme","namespace":"live","stream_id":"news-1"}
        \\]}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{"enabled":true,"streams":[
        \\  {"tenant":"acme","namespace":"live","stream_id":"news-1"},
        \\  {"tenant":"acme","namespace":"live","stream_id":"news-1"}
        \\]}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{"enabled":true,"streams":[
        \\  {"tenant":"acme","namespace":"live","stream_id":"news/1"}
        \\]}}
    ));
}

test "parses enabled SRT listener settings" {
    var config = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-srt"},
        \\  "control":{"enabled":false},
        \\  "srt":{
        \\    "enabled":true,
        \\    "listen":"127.0.0.1:19710",
        \\    "socket_id":9001,
        \\    "cookie_secret":"local-srt-cookie",
        \\    "maximum_sessions":32,
        \\    "gap_abandonment_timeout_us":150000,
        \\    "maximum_gop_cache_frames":256,
        \\    "maximum_gop_cache_bytes":1048576,
        \\    "maximum_total_subscriber_packets_per_poll":512,
        \\    "maximum_total_subscriber_bytes_per_poll":2097152,
        \\    "maximum_retransmission_bytes_per_poll":1048576,
        \\    "track_kind":"video",
        \\    "codec":"h264",
        \\    "payload_format":"annexb_elementary",
        \\    "clock_rate":90000
        \\  }
        \\}
    );
    defer config.deinit();
    try std.testing.expect(config.srt.enabled);
    try std.testing.expectEqualStrings("127.0.0.1:19710", config.srt.listen);
    try std.testing.expectEqual(@as(u32, 9001), config.srt.socket_id);
    try std.testing.expectEqual(@as(usize, 32), config.srt.maximum_sessions);
    try std.testing.expectEqual(@as(u32, 150_000), config.srt.gap_abandonment_timeout_us);
    try std.testing.expectEqual(@as(usize, 256), config.srt.maximum_gop_cache_frames);
    try std.testing.expectEqual(@as(usize, 1_048_576), config.srt.maximum_gop_cache_bytes);
    try std.testing.expectEqual(@as(usize, 512), config.srt.maximum_total_subscriber_packets_per_poll);
    try std.testing.expectEqual(@as(usize, 2_097_152), config.srt.maximum_total_subscriber_bytes_per_poll);
    try std.testing.expectEqual(@as(usize, 1_048_576), config.srt.maximum_retransmission_bytes_per_poll);

    var cache_disabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-srt-no-gop"},
        \\  "control":{"enabled":false},
        \\  "srt":{"enabled":true,"maximum_gop_cache_frames":0}
        \\}
    );
    defer cache_disabled.deinit();
    try std.testing.expectEqual(@as(usize, 0), cache_disabled.srt.maximum_gop_cache_frames);

    var byte_cache_disabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-srt-no-gop-bytes"},
        \\  "control":{"enabled":false},
        \\  "srt":{"enabled":true,"maximum_gop_cache_bytes":0}
        \\}
    );
    defer byte_cache_disabled.deinit();
    try std.testing.expectEqual(@as(usize, 0), byte_cache_disabled.srt.maximum_gop_cache_bytes);

    var disabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-srt-disabled"},
        \\  "control":{"enabled":false},
        \\  "srt":{"enabled":true,"gap_abandonment_timeout_us":0}
        \\}
    );
    defer disabled.deinit();
    try std.testing.expectEqual(@as(u32, 0), disabled.srt.gap_abandonment_timeout_us);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"gap_abandonment_timeout_us":60000001
        \\}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"maximum_gop_cache_frames":16385
        \\}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"maximum_gop_cache_bytes":268435457
        \\}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"maximum_retransmission_bytes_per_poll":1499
        \\}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"maximum_total_subscriber_packets_per_poll":0
        \\}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"srt":{
        \\  "enabled":true,"maximum_total_subscriber_bytes_per_poll":1499
        \\}}
    ));
}

test "SRT listener encryption settings are optional and validated" {
    var enabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-srt-encrypted"},
        \\  "control":{"enabled":false},
        \\  "srt":{
        \\    "enabled":true,
        \\    "encryption_cipher":"aes_256",
        \\    "encryption_passphrase":"correct horse battery staple"
        \\  }
        \\}
    );
    defer enabled.deinit();
    try std.testing.expectEqualStrings(
        "aes_256",
        enabled.srt.encryption_cipher,
    );
    try std.testing.expectEqualStrings(
        "correct horse battery staple",
        enabled.srt.encryption_passphrase,
    );

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "srt":{
        \\    "enabled":true,
        \\    "encryption_cipher":"aes_128"
        \\  }
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "srt":{
        \\    "enabled":true,
        \\    "encryption_passphrase":"secret"
        \\  }
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "srt":{
        \\    "enabled":true,
        \\    "encryption_cipher":"aes_192",
        \\    "encryption_passphrase":"secret"
        \\  }
        \\}
    ));
}

test "WebRTC config validates listener and DTLS identity fields" {
    var enabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-webrtc"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{
        \\    "enabled":true,
        \\    "listen":"0.0.0.0:19720",
        \\    "candidate_address":"127.0.0.1",
        \\    "candidate_port":50000,
        \\    "data_channel_enabled":true,
        \\    "data_channel_sctp_port":5001,
        \\    "data_channel_max_message_size":65536,
        \\    "data_channel_maximum_channels":16,
        \\    "data_channel_retransmission_timeout_ms":250,
        \\    "data_channel_maximum_retransmits":3,
        \\    "certificate_der_hex":"3082",
        \\    "private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"
        \\  }
        \\}
    );
    defer enabled.deinit();
    try std.testing.expect(enabled.webrtc.enabled);
    try std.testing.expectEqualStrings("0.0.0.0:19720", enabled.webrtc.listen);
    try std.testing.expectEqualStrings("127.0.0.1", enabled.webrtc.candidate_address);
    try std.testing.expectEqual(@as(u16, 50_000), enabled.webrtc.candidate_port);
    try std.testing.expectEqualStrings("3082", enabled.webrtc.certificate_der_hex);
    try std.testing.expect(enabled.webrtc.data_channel_enabled);
    try std.testing.expectEqual(@as(u16, 5001), enabled.webrtc.data_channel_sctp_port);
    try std.testing.expectEqual(@as(u32, 65_536), enabled.webrtc.data_channel_max_message_size);
    try std.testing.expectEqual(@as(usize, 16), enabled.webrtc.data_channel_maximum_channels);
    try std.testing.expectEqual(@as(u64, 250), enabled.webrtc.data_channel_retransmission_timeout_ms);
    try std.testing.expectEqual(@as(u8, 3), enabled.webrtc.data_channel_maximum_retransmits);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "webrtc":{"data_channel_enabled":true}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"data_channel_sctp_port":0,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"data_channel_max_message_size":4194305,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"data_channel_maximum_channels":257,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"data_channel_retransmission_timeout_ms":60001,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"data_channel_maximum_retransmits":17,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "webrtc":{"enabled":true,"certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"candidate_address":"not-an-ip","certificate_der_hex":"3082","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"certificate_der_hex":"zz","private_key_hex":"0000000000000000000000000000000000000000000000000000000000000001"}
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":true,"auth_token":"0123456789abcdef"},
        \\  "webrtc":{"enabled":true,"certificate_der_hex":"3082","private_key_hex":"00"}
        \\}
    ));
}

test "TURN config validates endpoint, credentials and retry bounds" {
    var enabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-turn"},
        \\  "control":{"enabled":false},
        \\  "turn":{
        \\    "enabled":true,
        \\    "server":"127.0.0.1:3478",
        \\    "bind":"127.0.0.1:0",
        \\    "address_family":"ipv6",
        \\    "username":"user",
        \\    "password":"pass",
        \\    "realm":"realm",
        \\    "nonce":"nonce",
        \\    "software":"RivuletTest",
        \\    "requested_lifetime_seconds":900,
        \\    "dont_fragment":true,
        \\    "initial_retry_ms":100,
        \\    "maximum_retry_ms":800,
        \\    "maximum_retransmits":3,
        \\    "automatic_allocation_refresh":false,
        \\    "automatic_authentication_retry":false,
        \\    "max_inbox_messages":8,
        \\    "maximum_permissions":4,
        \\    "maximum_channels":2,
        \\    "maximum_transactions":6
        \\  }
        \\}
    );
    defer enabled.deinit();
    try std.testing.expect(enabled.turn.enabled);
    try std.testing.expectEqualStrings("127.0.0.1:3478", enabled.turn.server);
    try std.testing.expectEqualStrings("127.0.0.1:0", enabled.turn.bind);
    try std.testing.expectEqualStrings("ipv6", enabled.turn.address_family);
    try std.testing.expectEqualStrings("", enabled.turn.additional_address_family);
    try std.testing.expectEqualStrings("user", enabled.turn.username);
    try std.testing.expectEqualStrings("pass", enabled.turn.password);
    try std.testing.expectEqualStrings("realm", enabled.turn.realm);
    try std.testing.expectEqualStrings("nonce", enabled.turn.nonce);
    try std.testing.expectEqualStrings("RivuletTest", enabled.turn.software);
    try std.testing.expectEqual(@as(u32, 900), enabled.turn.requested_lifetime_seconds);
    try std.testing.expect(enabled.turn.dont_fragment);
    try std.testing.expectEqual(@as(u64, 100), enabled.turn.initial_retry_ms);
    try std.testing.expectEqual(@as(u64, 800), enabled.turn.maximum_retry_ms);
    try std.testing.expectEqual(@as(u8, 3), enabled.turn.maximum_retransmits);
    try std.testing.expect(!enabled.turn.automatic_allocation_refresh);
    try std.testing.expect(!enabled.turn.automatic_authentication_retry);
    try std.testing.expectEqual(@as(usize, 8), enabled.turn.max_inbox_messages);
    try std.testing.expectEqual(@as(usize, 4), enabled.turn.maximum_permissions);
    try std.testing.expectEqual(@as(usize, 2), enabled.turn.maximum_channels);
    try std.testing.expectEqual(@as(usize, 6), enabled.turn.maximum_transactions);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","server":"localhost:3478"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","server":"127.0.0.1"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","server":"0.0.0.0:3478"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","bind":"not-an-address"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","address_family":"ipv5"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","nonce":"nonce"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","requested_lifetime_seconds":3601}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","initial_retry_ms":900,"maximum_retry_ms":800}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","maximum_retransmits":33}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"x"},"control":{"enabled":false},"turn":{"enabled":true,"username":"user","password":"pass","max_inbox_messages":0}}
    ));
}

test "TURN config validates additional address family dual allocation" {
    var dual = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-turn-dual"},
        \\  "control":{"enabled":false},
        \\  "turn":{
        \\    "enabled":true,
        \\    "server":"127.0.0.1:3478",
        \\    "additional_address_family":"ipv6",
        \\    "username":"user",
        \\    "password":"pass"
        \\  }
        \\}
    );
    defer dual.deinit();
    try std.testing.expectEqualStrings("", dual.turn.address_family);
    try std.testing.expectEqualStrings(
        "ipv6",
        dual.turn.additional_address_family,
    );

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "turn":{
        \\    "enabled":true,
        \\    "username":"user",
        \\    "password":"pass",
        \\    "additional_address_family":"ipv4"
        \\  }
        \\}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"x"},
        \\  "control":{"enabled":false},
        \\  "turn":{
        \\    "enabled":true,
        \\    "username":"user",
        \\    "password":"pass",
        \\    "address_family":"ipv4",
        \\    "additional_address_family":"ipv6"
        \\  }
        \\}
    ));
}

fn expectInvalidTurnServerConfig(fields: []const u8) !void {
    var buffer: [2_048]u8 = undefined;
    const text = try std.fmt.bufPrint(
        &buffer,
        "{{\"server\":{{\"id\":\"x\"}},\"control\":{{\"enabled\":false}},\"turn_server\":{s}}}",
        .{fields},
    );
    try std.testing.expectError(
        error.InvalidConfig,
        parse(std.testing.allocator, text),
    );
}

test "TURN server config validates relay pool, credentials and secrets" {
    var enabled = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-turn-server"},
        \\  "control":{"enabled":false},
        \\  "turn_server":{
        \\    "enabled":true,
        \\    "listen":"127.0.0.1:3478",
        \\    "realm":"rivulet-test",
        \\    "nonce":"nonce-test",
        \\    "software":"Rivulet Test TURN",
        \\    "credentials":[
        \\      {"username":"alice","password":"secret-a"},
        \\      {"username":"bob","password":"secret-b"}
        \\    ],
        \\    "ipv4_relay_address":"127.0.0.1",
        \\    "ipv6_relay_address":"[::1]",
        \\    "relay_port_start":50000,
        \\    "relay_port_end":50003,
        \\    "default_lifetime_seconds":900,
        \\    "maximum_lifetime_seconds":1800,
        \\    "maximum_allocations":32,
        \\    "maximum_allocations_per_user":8,
        \\    "maximum_permissions_per_allocation":12,
        \\    "maximum_channels_per_allocation":6,
        \\    "reservation_lifetime_seconds":45,
        \\    "maximum_reservations":16,
        \\    "reservation_token_key_hex":
        \\      "00112233445566778899aabbccddeeff",
        \\    "supports_dont_fragment":true,
        \\    "raw_icmp":true,
        \\    "maximum_datagram_size":16384,
        \\    "tcp_listen":"127.0.0.1:3479",
        \\    "maximum_tcp_connections":12,
        \\    "maximum_tcp_message_size":32768
        \\  }
        \\}
    );
    defer enabled.deinit();
    try std.testing.expect(enabled.turn_server.enabled);
    try std.testing.expectEqualStrings(
        "rivulet-test",
        enabled.turn_server.realm,
    );
    try std.testing.expectEqualStrings(
        "nonce-test",
        enabled.turn_server.nonce,
    );
    try std.testing.expectEqualStrings(
        "Rivulet Test TURN",
        enabled.turn_server.software,
    );
    try std.testing.expectEqual(@as(usize, 2), enabled.turn_server.credentials.len);
    try std.testing.expectEqualStrings(
        "alice",
        enabled.turn_server.credentials[0].username,
    );
    try std.testing.expectEqualStrings(
        "secret-a",
        enabled.turn_server.credentials[0].password,
    );
    try std.testing.expectEqualStrings(
        "bob",
        enabled.turn_server.credentials[1].username,
    );
    try std.testing.expectEqualStrings("[::1]", enabled.turn_server.ipv6_relay_address);
    try std.testing.expectEqual(@as(u16, 50000), enabled.turn_server.relay_port_start);
    try std.testing.expectEqual(@as(u16, 50003), enabled.turn_server.relay_port_end);
    try std.testing.expectEqual(@as(u32, 900), enabled.turn_server.default_lifetime_seconds);
    try std.testing.expectEqual(@as(u32, 1800), enabled.turn_server.maximum_lifetime_seconds);
    try std.testing.expectEqual(@as(usize, 32), enabled.turn_server.maximum_allocations);
    try std.testing.expectEqual(@as(usize, 8), enabled.turn_server.maximum_allocations_per_user);
    try std.testing.expectEqual(
        @as(usize, 12),
        enabled.turn_server.maximum_permissions_per_allocation,
    );
    try std.testing.expectEqual(
        @as(usize, 6),
        enabled.turn_server.maximum_channels_per_allocation,
    );
    try std.testing.expectEqual(@as(u32, 45), enabled.turn_server.reservation_lifetime_seconds);
    try std.testing.expectEqual(@as(usize, 16), enabled.turn_server.maximum_reservations);
    try std.testing.expectEqualStrings(
        "00112233445566778899aabbccddeeff",
        enabled.turn_server.reservation_token_key_hex,
    );
    try std.testing.expect(enabled.turn_server.supports_dont_fragment);
    try std.testing.expect(enabled.turn_server.raw_icmp);
    try std.testing.expectEqual(
        @as(usize, 16_384),
        enabled.turn_server.maximum_datagram_size,
    );
    try std.testing.expectEqualStrings(
        "127.0.0.1:3479",
        enabled.turn_server.tcp_listen,
    );
    try std.testing.expectEqual(
        @as(usize, 12),
        enabled.turn_server.maximum_tcp_connections,
    );
    try std.testing.expectEqual(
        @as(usize, 32_768),
        enabled.turn_server.maximum_tcp_message_size,
    );

    try expectInvalidTurnServerConfig(
        \\{"enabled":true}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "listen": "localhost:3478",
        \\  "credentials": [{"username":"u","password":"p"}]
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [
        \\    {"username":"u","password":"p"},
        \\    {"username":"u","password":"q"}
        \\  ]
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "ipv4_relay_address": ""
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "ipv4_relay_address": "::1"
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "ipv4_relay_address": "0.0.0.0"
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "relay_port_start": 1023
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "ipv6_relay_address": "[::1]",
        \\  "relay_port_start": 49152,
        \\  "relay_port_end": 49351
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "reservation_lifetime_seconds": 29
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "reservation_token_key_hex": "0011"
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "maximum_datagram_size": 65536
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "tcp_listen": "localhost:3479"
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "maximum_tcp_connections": 65
        \\}
    );
    try expectInvalidTurnServerConfig(
        \\{
        \\  "enabled": true,
        \\  "credentials": [{"username":"u","password":"p"}],
        \\  "maximum_tcp_message_size": 65541
        \\}
    );
}

test "SIP config owns credentials and validates safe bounds" {
    var config = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-sip"},
        \\  "control":{"enabled":false},
        \\  "sip":{
        \\    "enabled":true,
        \\    "domain":"example.com",
        \\    "realm":"example",
        \\    "contact_uri":"sip:rivulet@example.com:5060;transport=tcp",
        \\    "credentials":[{"username":"alice","password":"secret"}],
        \\    "minimum_expires_seconds":30,
        \\    "default_expires_seconds":600,
        \\    "maximum_expires_seconds":7200
        \\  }
        \\}
    );
    defer config.deinit();
    try std.testing.expect(config.sip.enabled);
    try std.testing.expectEqualStrings("example.com", config.sip.domain);
    try std.testing.expectEqualStrings("example", config.sip.realm);
    try std.testing.expectEqualStrings(
        "sip:rivulet@example.com:5060;transport=tcp",
        config.sip.contact_uri,
    );
    try std.testing.expectEqual(@as(usize, 1), config.sip.credentials.len);
    try std.testing.expectEqualStrings(
        "alice",
        config.sip.credentials[0].username,
    );
    try std.testing.expectEqualStrings(
        "secret",
        config.sip.credentials[0].password,
    );
    try std.testing.expectEqual(
        @as(u32, 600),
        config.sip.default_expires_seconds,
    );
}

test "SIP config rejects missing credentials and inconsistent policy" {
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"sip-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"sip-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true,
        \\   "credentials":[{"username":"alice","password":"secret"}],
        \\   "minimum_expires_seconds":120,
        \\   "default_expires_seconds":60}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"sip-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true,
        \\   "credentials":[{"username":"alice","password":"secret"},
        \\     {"username":"alice","password":"other"}]}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"sip-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true,
        \\   "udp_listen":"127.0.0.1:0",
        \\   "credentials":[{"username":"alice","password":"secret"}]}}
    ));
}

test "GB28181 config requires SIP and validates bounded device policy" {
    var config = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-gb"},
        \\  "control":{"enabled":false},
        \\  "sip":{
        \\    "enabled":true,
        \\    "domain":"3402000000",
        \\    "realm":"3402000000",
        \\    "credentials":[
        \\      {"username":"34020000001320000001","password":"secret"}
        \\    ]
        \\  },
        \\  "gb28181":{
        \\    "enabled":true,
        \\    "platform_id":"34020000002000000001",
        \\    "keepalive_timeout_seconds":120,
        \\    "maximum_devices":16,
        \\    "maximum_catalog_items_per_device":32,
        \\    "maximum_field_bytes":128
        \\  }
        \\}
    );
    defer config.deinit();
    try std.testing.expect(config.gb28181.enabled);
    try std.testing.expectEqualStrings(
        "34020000002000000001",
        config.gb28181.platform_id,
    );
    try std.testing.expectEqual(
        @as(u32, 120),
        config.gb28181.keepalive_timeout_seconds,
    );
    try std.testing.expectEqual(
        @as(usize, 16),
        config.gb28181.maximum_devices,
    );

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"gb-bad"},"control":{"enabled":false},
        \\ "gb28181":{"enabled":true,
        \\ "platform_id":"34020000002000000001"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"gb-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true,
        \\   "credentials":[{"username":"34020000001320000001",
        \\   "password":"secret"}]},
        \\ "gb28181":{"enabled":true,"platform_id":"123"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"gb-bad"},"control":{"enabled":false},
        \\ "sip":{"enabled":true,
        \\   "credentials":[{"username":"34020000001320000001",
        \\   "password":"secret"}]},
        \\ "gb28181":{"enabled":true,
        \\   "platform_id":"34020000002000000001",
        \\   "maximum_field_bytes":8}}
    ));
}

test "ONVIF config validates discovery, identity and credentials" {
    var config = try parse(std.testing.allocator,
        \\{
        \\  "server":{"id":"rivulet-onvif"},
        \\  "control":{"enabled":false},
        \\  "onvif":{
        \\    "enabled":true,
        \\    "http_listen":"127.0.0.1:18080",
        \\    "advertised_host":"127.0.0.1",
        \\    "discovery_enabled":true,
        \\    "discovery_listen":"127.0.0.1:13702",
        \\    "discovery_group":"239.255.255.250:3702",
        \\    "device_uuid":"urn:uuid:11111111-2222-4333-8444-555555555555",
        \\    "device_name":"Rivulet Test",
        \\    "stream_uri":"rtsp://127.0.0.1:8554/live",
        \\    "profile_token":"profile_main",
        \\    "profile_name":"Rivulet Main",
        \\    "width":640,
        \\    "height":480,
        \\    "frame_rate":15,
        \\    "bitrate_kbps":1000,
        \\    "gop_length":30,
        \\    "username":"admin",
        \\    "password":"secret",
        \\    "realm":"rivulet",
        \\    "nonce_ttl_seconds":120,
        \\    "replay_ttl_seconds":120,
        \\    "maximum_nonces":32,
        \\    "maximum_replay_records":64,
        \\    "maximum_message_bytes":32768
        \\  }
        \\}
    );
    defer config.deinit();
    try std.testing.expect(config.onvif.enabled);
    try std.testing.expectEqualStrings(
        "127.0.0.1:18080",
        config.onvif.http_listen,
    );
    try std.testing.expectEqual(@as(u16, 640), config.onvif.width);
    try std.testing.expectEqual(@as(u32, 32_768), config.onvif.maximum_message_bytes);
    try std.testing.expectEqualStrings("admin", config.onvif.username);
    try std.testing.expectEqualStrings("secret", config.onvif.password);

    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"onvif-bad"},"control":{"enabled":false},
        \\ "onvif":{"enabled":true,"http_listen":"127.0.0.1:18080",
        \\ "advertised_host":"127.0.0.1","device_uuid":"bad",
        \\ "stream_uri":"rtsp://127.0.0.1/live","username":"admin",
        \\ "password":"secret"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"onvif-bad"},"control":{"enabled":false},
        \\ "onvif":{"enabled":true,"http_listen":"127.0.0.1:18080",
        \\ "advertised_host":"127.0.0.1",
        \\ "device_uuid":"urn:uuid:11111111-2222-4333-8444-555555555555",
        \\ "stream_uri":"http://127.0.0.1/live","username":"admin",
        \\ "password":"secret"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"onvif-bad"},"control":{"enabled":false},
        \\ "onvif":{"enabled":true,"http_listen":"127.0.0.1:18080",
        \\ "advertised_host":"127.0.0.1",
        \\ "device_uuid":"urn:uuid:11111111-2222-4333-8444-555555555555",
        \\ "stream_uri":"rtsp://127.0.0.1/live"}}
    ));
    try std.testing.expectError(error.InvalidConfig, parse(std.testing.allocator,
        \\{"server":{"id":"onvif-bad"},"control":{"enabled":false},
        \\ "onvif":{"enabled":true,"http_listen":"127.0.0.1:18080",
        \\ "advertised_host":"127.0.0.1","discovery_enabled":true,
        \\ "discovery_listen":"127.0.0.1:13702",
        \\ "discovery_group":"192.168.1.10:3702",
        \\ "device_uuid":"urn:uuid:11111111-2222-4333-8444-555555555555",
        \\ "stream_uri":"rtsp://127.0.0.1/live","username":"admin",
        \\ "password":"secret"}}
    ));
}

test "config version and schema are phase aligned" {
    try std.testing.expectEqualStrings("0.2.0-phase2", version);
    try std.testing.expect(std.mem.indexOf(u8, json_schema, "\"const\": 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_schema, "\"turn_server\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_schema, "\"onvif\"") != null);
    var schema = try std.json.parseFromSlice(
        std.json.Value,
        std.testing.allocator,
        json_schema,
        .{},
    );
    defer schema.deinit();
    try std.testing.expect(schema.value == .object);
}
