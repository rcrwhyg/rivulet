const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtp = b.dependency("rivulet_rtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtp");
    const rtcp = b.dependency("rivulet_rtcp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_rtcp");

    const srtp = b.addModule("rivulet_srtp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtp", .module = rtp },
            .{ .name = "rivulet_rtcp", .module = rtcp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_srtp",
        .root_module = srtp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = srtp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/srtp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_srtp", .module = srtp },
            .{ .name = "rivulet_rtp", .module = rtp },
            .{ .name = "rivulet_rtcp", .module = rtcp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run rivulet_srtp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
