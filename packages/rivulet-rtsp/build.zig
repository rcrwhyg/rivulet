const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtp = b.dependency("rivulet_rtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp");
    const sdp = b.dependency("rivulet_sdp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_sdp");

    const rtsp = b.addModule("rivulet_rtsp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
            .{ .name = "rivulet_sdp", .module = sdp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtsp",
        .root_module = rtsp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtsp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtsp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtsp", .module = rtsp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const session_integration = b.createModule(.{
        .root_source_file = b.path("tests/rtsp_session_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtsp", .module = rtsp },
        },
    });
    const session_tests = b.addTest(.{ .root_module = session_integration });
    const run_session_tests = b.addRunArtifact(session_tests);

    const test_step = b.step("test", "Run rivulet_rtsp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
    test_step.dependOn(&run_session_tests.step);
}
