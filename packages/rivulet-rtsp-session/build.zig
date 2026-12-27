const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sdp = b.dependency("rivulet_sdp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_sdp");
    const rtsp = b.dependency("rivulet_rtsp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtsp");

    const rtsp_session = b.addModule("rivulet_rtsp_session", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_sdp", .module = sdp },
            .{ .name = "rivulet_rtsp", .module = rtsp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtsp_session",
        .root_module = rtsp_session,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtsp_session });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtsp_session_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{
                .name = "rivulet_rtsp_session",
                .module = rtsp_session,
            },
            .{ .name = "rivulet_rtsp", .module = rtsp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step(
        "test",
        "Run rivulet_rtsp_session tests",
    );
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
