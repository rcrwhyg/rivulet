const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const rtcp = b.addModule("rivulet_rtcp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_rtcp",
        .root_module = rtcp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = rtcp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/rtcp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_rtcp", .module = rtcp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run rivulet_rtcp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
