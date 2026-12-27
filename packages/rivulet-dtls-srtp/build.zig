const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sdp = b.dependency("rivulet_sdp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_sdp");
    const srtp = b.dependency("rivulet_srtp", .{
        .target = target,
        .optimize = optimize,
    }).module("rivulet_srtp");

    const dtls_srtp = b.addModule("rivulet_dtls_srtp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_sdp", .module = sdp },
            .{ .name = "rivulet_srtp", .module = srtp },
        },
    });

    const library = b.addLibrary(.{
        .linkage = .static,
        .name = "rivulet_dtls_srtp",
        .root_module = dtls_srtp,
    });
    b.installArtifact(library);

    const source_tests = b.addTest(.{ .root_module = dtls_srtp });
    const run_source_tests = b.addRunArtifact(source_tests);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/dtls_srtp_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rivulet_dtls_srtp", .module = dtls_srtp },
            .{ .name = "rivulet_sdp", .module = sdp },
            .{ .name = "rivulet_srtp", .module = srtp },
        },
    });
    const integration_tests = b.addTest(.{ .root_module = integration });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run rivulet_dtls_srtp tests");
    test_step.dependOn(&run_source_tests.step);
    test_step.dependOn(&run_integration_tests.step);
}
