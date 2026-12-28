const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtcp = b.dependency("rivulet_rtcp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtcp");

    const rtp_analysis = b.addModule("rivulet_rtp_analysis", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtcp", .module = rtcp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtp_analysis",
        .root_module = rtp_analysis,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtp_analysis });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtp_analysis_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp_analysis", .module = rtp_analysis },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step(
        "test",
        "Run rivulet_rtp_analysis tests",
    );
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
