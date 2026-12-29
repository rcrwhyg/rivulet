const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sdp = b.addModule("rivulet_sdp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_sdp",
        .root_module = sdp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = sdp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/sdp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_sdp", .module = sdp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const structured_integration = b.createModule(.{
        .root_source_file = b.path("tests/structured_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_sdp", .module = sdp },
        },
    });
    const structured_tests = b.addTest(.{
        .root_module = structured_integration,
    });
    const run_structured_tests = b.addRunArtifact(structured_tests);

    const test_step = b.step("test", "Run rivulet_sdp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
    test_step.dependOn(&run_structured_tests.step);
}
