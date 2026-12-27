const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtp = b.dependency("rivulet_rtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp");

    const rtp_h264 = b.addModule("rivulet_rtp_h264", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtp_h264",
        .root_module = rtp_h264,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtp_h264 });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtp_h264_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{
                .name = "rivulet_rtp_h264",
                .module = rtp_h264,
            },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step(
        "test",
        "Run rivulet_rtp_h264 tests",
    );
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
