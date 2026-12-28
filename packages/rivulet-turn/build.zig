const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const stun = b.dependency("rivulet_stun", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_stun");

    const turn = b.addModule("rivulet_turn", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_stun", .module = stun },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_turn",
        .root_module = turn,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = turn });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/turn_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_turn", .module = turn },
            .{ .name = "rivulet_stun", .module = stun },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const server_integration = b.createModule(.{
        .root_source_file = b.path("tests/turn_server_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_turn", .module = turn },
            .{ .name = "rivulet_stun", .module = stun },
        },
    });
    const server_tests = b.addTest(.{ .root_module = server_integration });
    const run_server_tests = b.addRunArtifact(server_tests);

    const test_step = b.step("test", "Run rivulet_turn tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
    test_step.dependOn(&run_server_tests.step);
}
