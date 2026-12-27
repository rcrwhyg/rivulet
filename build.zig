const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const core = b.addModule("rivulet-core", .{
        .root_source_file = b.path("libs/core/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const config = b.addModule("rivulet-config", .{
        .root_source_file = b.path("libs/config/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
        },
    });

    const net = b.addModule("rivulet-net", .{
        .root_source_file = b.path("libs/net/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
        },
    });

    const media = b.addModule("rivulet-media", .{
        .root_source_file = b.path("libs/media/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-net", .module = net },
        },
    });

    const formats = b.addModule("rivulet-formats", .{
        .root_source_file = b.path("libs/formats/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-net", .module = net },
        },
    });

    const rtp = b.dependency("rivulet_rtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp");

    const rtcp = b.dependency("rivulet_rtcp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtcp");

    const sdp = b.dependency("rivulet_sdp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_sdp");

    const stun = b.dependency("rivulet_stun", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_stun");

    const ice = b.dependency("rivulet_ice", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_ice");

    const turn = b.dependency("rivulet_turn", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_turn");

    const turn_server = b.dependency("rivulet_turn_server", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_turn_server");

    const srtp = b.dependency("rivulet_srtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_srtp");

    const dtls_srtp = b.dependency("rivulet_dtls_srtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_dtls_srtp");

    const dtls = b.dependency("rivulet_dtls", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_dtls");

    const rtp_analysis = b.dependency("rivulet_rtp_analysis", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp_analysis");

    const rtp_h264 = b.dependency("rivulet_rtp_h264", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp_h264");

    const rtmp = b.dependency("rivulet_rtmp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtmp");

    const rtsp = b.dependency("rivulet_rtsp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtsp");

    const rtsp_session = b.dependency("rivulet_rtsp_session", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtsp_session");

    const srt = b.dependency("rivulet_srt", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_srt");

    const sip = b.dependency("rivulet_sip", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_sip");

    const protocols = b.addModule("rivulet-protocols", .{
        .root_source_file = b.path("libs/protocols/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-net", .module = net },
            .{ .name = "rivulet_rtp", .module = rtp },
            .{ .name = "rivulet_rtcp", .module = rtcp },
            .{ .name = "rivulet_sdp", .module = sdp },
            .{ .name = "rivulet_rtmp", .module = rtmp },
            .{ .name = "rivulet_rtsp", .module = rtsp },
            .{ .name = "rivulet_rtsp_session", .module = rtsp_session },
        },
    });

    const crypto_transport = b.addModule("rivulet-crypto-transport", .{
        .root_source_file = b.path("libs/crypto-transport/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-net", .module = net },
            .{ .name = "rivulet-protocols", .module = protocols },
            .{ .name = "rivulet_sdp", .module = sdp },
            .{ .name = "rivulet_stun", .module = stun },
            .{ .name = "rivulet_ice", .module = ice },
            .{ .name = "rivulet_turn", .module = turn },
            .{ .name = "rivulet_turn_server", .module = turn_server },
            .{ .name = "rivulet_srtp", .module = srtp },
            .{ .name = "rivulet_dtls_srtp", .module = dtls_srtp },
            .{ .name = "rivulet_dtls", .module = dtls },
            .{ .name = "rivulet_rtp_analysis", .module = rtp_analysis },
            .{ .name = "rivulet_rtp_h264", .module = rtp_h264 },
            .{ .name = "rivulet_srt", .module = srt },
        },
    });

    const observability = b.addModule("rivulet-observability", .{
        .root_source_file = b.path("libs/observability/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
        },
    });

    const server = b.addModule("rivulet-server", .{
        .root_source_file = b.path("libs/server/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-config", .module = config },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-net", .module = net },
            .{ .name = "rivulet-observability", .module = observability },
            .{ .name = "rivulet-protocols", .module = protocols },
            .{ .name = "rivulet-crypto-transport", .module = crypto_transport },
            .{ .name = "rivulet_sip", .module = sip },
        },
    });

    const golden_tests = b.createModule(.{
        .root_source_file = b.path("tests/golden/phase3/golden_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-protocols", .module = protocols },
            .{ .name = "rivulet-formats", .module = formats },
        },
    });

    const app_module = b.createModule(.{
        .root_source_file = b.path("apps/rivulet/src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-net", .module = net },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-protocols", .module = protocols },
            .{ .name = "rivulet-crypto-transport", .module = crypto_transport },
            .{ .name = "rivulet-config", .module = config },
            .{ .name = "rivulet-server", .module = server },
            .{ .name = "rivulet-observability", .module = observability },
        },
    });

    const exe = b.addExecutable(.{
        .name = "rivulet",
        .root_module = app_module,
    });
    b.installArtifact(exe);

    const phase4_validator_module = b.createModule(.{
        .root_source_file = b.path("apps/rivulet-tools/phase4_validate.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-formats", .module = formats },
        },
    });
    const phase4_validator = b.addExecutable(.{
        .name = "rivulet-phase4-validate",
        .root_module = phase4_validator_module,
    });
    b.installArtifact(phase4_validator);

    const phase6_gb28181_validator_module = b.createModule(.{
        .root_source_file = b.path(
            "apps/rivulet-tools/phase6_gb28181_media_validate.zig",
        ),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet-core", .module = core },
            .{ .name = "rivulet-media", .module = media },
            .{ .name = "rivulet-protocols", .module = protocols },
            .{ .name = "rivulet_rtp", .module = rtp },
        },
    });
    const phase6_gb28181_validator = b.addExecutable(.{
        .name = "rivulet-phase6-gb28181-validate",
        .root_module = phase6_gb28181_validator_module,
    });
    b.installArtifact(phase6_gb28181_validator);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the rivulet CLI");
    run_step.dependOn(&run_cmd.step);

    const modules = [_]*std.Build.Module{
        core,
        config,
        net,
        media,
        formats,
        rtp,
        rtcp,
        sdp,
        stun,
        ice,
        turn,
        turn_server,
        srtp,
        dtls_srtp,
        dtls,
        rtp_analysis,
        rtp_h264,
        rtmp,
        rtsp,
        rtsp_session,
        srt,
        sip,
        protocols,
        crypto_transport,
        observability,
        server,
        golden_tests,
        app_module,
    };

    const test_step = b.step("test", "Run all Rivulet tests");
    for (modules) |module| {
        const module_tests = b.addTest(.{ .root_module = module });
        test_step.dependOn(&b.addRunArtifact(module_tests).step);
    }
}
