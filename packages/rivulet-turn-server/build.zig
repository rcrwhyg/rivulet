const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const stun = b.dependency("rivulet_stun", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_stun");
    const turn = b.dependency("rivulet_turn", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_turn");

    const turn_server = b.addModule("rivulet_turn_server", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_stun", .module = stun },
            .{ .name = "rivulet_turn", .module = turn },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_turn_server",
        .root_module = turn_server,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = turn_server });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/turn_server_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_turn_server", .module = turn_server },
            .{ .name = "rivulet_stun", .module = stun },
            .{ .name = "rivulet_turn", .module = turn },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run rivulet_turn_server tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
