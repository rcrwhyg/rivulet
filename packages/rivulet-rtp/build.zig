const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtp = b.addModule("rivulet_rtp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtp",
        .root_module = rtp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const rtcp_integration = b.createModule(.{
        .root_source_file = b.path("tests/rtcp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
        },
    });
    const rtcp_tests = b.addTest(.{ .root_module = rtcp_integration });
    const run_rtcp_tests = b.addRunArtifact(rtcp_tests);

    const controls_integration = b.createModule(.{
        .root_source_file = b.path("tests/rtp_controls_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
        },
    });
    const controls_tests = b.addTest(.{ .root_module = controls_integration });
    const run_controls_tests = b.addRunArtifact(controls_tests);

    const test_step = b.step("test", "Run rivulet_rtp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
    test_step.dependOn(&run_rtcp_tests.step);
    test_step.dependOn(&run_controls_tests.step);
}
