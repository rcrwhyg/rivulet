const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const Action = enum {
    list,
    fmt,
    run_test,
    build,
    cross,
    target,
};

const Options = struct {
    action: Action = .run_test,
    package_filter: ?[]const u8 = null,
    target: ?[]const u8 = null,
};

const PackageCommand = struct {
    name: []const u8,
    argv: []const []const u8,
    owned_target_flag: ?[]u8 = null,
    owned_target_argv: ?[][]const u8 = null,
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();
    const options = parseOptions(&args) catch |err| {
        std.debug.print("invalid package-check arguments: {t}\n", .{err});
        std.process.exit(2);
    };
    run(init.io, allocator, options) catch |err| {
        std.debug.print("package check failed: {t}\n", .{err});
        std.process.exit(1);
    };
}

fn parseOptions(args: *std.process.Args.Iterator) !Options {
    var options: Options = .{};
    var action_seen = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--list")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .list;
            action_seen = true;
        } else if (std.mem.eql(u8, arg, "--fmt")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .fmt;
            action_seen = true;
        } else if (std.mem.eql(u8, arg, "--test")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .run_test;
            action_seen = true;
        } else if (std.mem.eql(u8, arg, "--build")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .build;
            action_seen = true;
        } else if (std.mem.eql(u8, arg, "--cross")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .cross;
            action_seen = true;
        } else if (std.mem.eql(u8, arg, "--target")) {
            if (action_seen) return error.InvalidArguments;
            options.action = .target;
            action_seen = true;
            options.target = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--package")) {
            options.package_filter = args.next() orelse
                return error.InvalidArguments;
        } else {
            return error.InvalidArguments;
        }
    }
    if (options.action == .target and options.target == null) {
        return error.InvalidArguments;
    }
    return options;
}

fn run(io: Io, allocator: Allocator, options: Options) !void {
    var packages = try discoverPackages(allocator, io);
    defer freePackageNames(allocator, packages);
    if (options.package_filter) |wanted| {
        var found = false;
        for (packages) |name| {
            if (std.mem.eql(u8, name, wanted)) {
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("package not found: {s}\n", .{wanted});
            return error.PackageNotFound;
        }
        const single = try allocator.alloc([]const u8, 1);
        single[0] = try allocator.dupe(u8, wanted);
        freePackageNames(allocator, packages);
        packages = single;
    }

    if (options.action == .list) {
        const json = try formatPackageListJson(allocator, packages);
        defer allocator.free(json);
        try std.Io.File.stdout().writeStreamingAll(io, json);
        try std.Io.File.stdout().writeStreamingAll(io, "\n");
        return;
    }
    if (packages.len == 0) {
        std.debug.print(
            "no packages discovered; package {s} checks skipped.\n",
            .{actionName(options.action)},
        );
        return;
    }

    for (packages) |package_name| {
        const commands = try commandsForPackage(
            allocator,
            package_name,
            options,
        );
        defer freeCommands(allocator, commands);
        for (commands) |command| {
            try runCommand(io, allocator, command);
        }
    }
    std.debug.print("package {s} checks passed ({d} packages).\n", .{
        actionName(options.action),
        packages.len,
    });
}

fn actionName(action: Action) []const u8 {
    return switch (action) {
        .run_test => "test",
        else => @tagName(action),
    };
}

fn discoverPackages(
    allocator: Allocator,
    io: Io,
) ![]const []const u8 {
    var packages: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (packages.items) |name| allocator.free(name);
        packages.deinit(allocator);
    }
    const dir = std.Io.Dir.cwd().openDir(
        io,
        "packages",
        .{ .iterate = true, .follow_symlinks = false },
    ) catch |err| switch (err) {
        error.FileNotFound => return packages.toOwnedSlice(allocator),
        else => return err,
    };
    defer dir.close(io);
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        if (!std.mem.startsWith(u8, entry.name, "rivulet-")) continue;
        try packages.append(allocator, try allocator.dupe(u8, entry.name));
    }
    std.mem.sort([]const u8, packages.items, {}, stringLess);
    return packages.toOwnedSlice(allocator);
}

fn commandsForPackage(
    allocator: Allocator,
    package_name: []const u8,
    options: Options,
) ![]PackageCommand {
    switch (options.action) {
        .list => return error.InvalidArguments,
        .fmt => {
            const commands = try allocator.alloc(PackageCommand, 1);
            commands[0] = .{
                .name = package_name,
                .argv = &.{ "zig", "fmt", "--check", "." },
            };
            return commands;
        },
        .run_test => {
            const commands = try allocator.alloc(PackageCommand, 1);
            commands[0] = .{
                .name = package_name,
                .argv = &.{ "zig", "build", "test" },
            };
            return commands;
        },
        .build => {
            const commands = try allocator.alloc(PackageCommand, 1);
            commands[0] = .{
                .name = package_name,
                .argv = &.{ "zig", "build" },
            };
            return commands;
        },
        .cross => {
            const commands = try allocator.alloc(PackageCommand, 1);
            commands[0] = .{
                .name = package_name,
                .argv = &.{
                    "zig",
                    "build",
                    "-Dtarget=x86_64-windows-gnu",
                },
            };
            return commands;
        },
        .target => {
            const flag = try allocator.print(
                "-Dtarget={s}",
                .{options.target.?},
            );
            errdefer allocator.free(flag);
            const argv = try allocator.alloc([]const u8, 3);
            errdefer allocator.free(argv);
            argv[0] = "zig";
            argv[1] = "build";
            argv[2] = flag;
            const commands = try allocator.alloc(PackageCommand, 1);
            commands[0] = .{
                .name = package_name,
                .argv = argv,
                .owned_target_flag = flag,
                .owned_target_argv = argv,
            };
            return commands;
        },
    }
}

fn freeCommands(
    allocator: Allocator,
    commands: []PackageCommand,
) void {
    for (commands) |command| {
        if (command.owned_target_flag) |flag| allocator.free(flag);
        if (command.owned_target_argv) |argv| allocator.free(argv);
    }
    allocator.free(commands);
}

fn runCommand(
    io: Io,
    allocator: Allocator,
    command: PackageCommand,
) !void {
    const package_dir = try allocator.print(
        "packages/{s}",
        .{command.name},
    );
    defer allocator.free(package_dir);
    var child = try std.process.spawn(io, .{
        .argv = command.argv,
        .cwd = .{ .path = package_dir },
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    defer child.kill(io);
    const term = try child.wait(io);
    if (!term.success()) return error.PackageCommandFailed;
}

fn formatPackageListJson(
    allocator: Allocator,
    packages: []const []const u8,
) ![]u8 {
    var output: std.ArrayListUnmanaged(u8) = .empty;
    errdefer output.deinit(allocator);
    try output.append(allocator, '[');
    for (packages, 0..) |name, index| {
        if (index != 0) try output.append(allocator, ',');
        try output.append(allocator, '"');
        try output.appendSlice(allocator, name);
        try output.append(allocator, '"');
    }
    try output.append(allocator, ']');
    return output.toOwnedSlice(allocator);
}

fn freePackageNames(
    allocator: Allocator,
    packages: []const []const u8,
) void {
    for (packages) |name| allocator.free(name);
    if (packages.len != 0) allocator.free(packages);
}

fn stringLess(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.lessThan(u8, left, right);
}

test "package list JSON handles empty and populated lists" {
    const empty = try formatPackageListJson(std.testing.allocator, &.{});
    defer std.testing.allocator.free(empty);
    try std.testing.expectEqualStrings("[]", empty);

    const names = [_][]const u8{ "rivulet-ice", "rivulet-stun" };
    const populated = try formatPackageListJson(
        std.testing.allocator,
        &names,
    );
    defer std.testing.allocator.free(populated);
    try std.testing.expectEqualStrings(
        "[\"rivulet-ice\",\"rivulet-stun\"]",
        populated,
    );
}

test "cross package commands cover required Windows target" {
    const names = [_][]const u8{"rivulet-stun"};
    const commands = try commandsForPackage(
        std.testing.allocator,
        names[0],
        .{ .action = .cross },
    );
    defer std.testing.allocator.free(commands);
    try std.testing.expectEqual(@as(usize, 1), commands.len);
    try std.testing.expectEqualStrings(
        "-Dtarget=x86_64-windows-gnu",
        commands[0].argv[2],
    );
    const freebsd = try commandsForPackage(
        std.testing.allocator,
        names[0],
        .{ .action = .target, .target = "x86_64-freebsd" },
    );
    defer freeCommands(std.testing.allocator, freebsd);
    try std.testing.expectEqual(@as(usize, 1), freebsd.len);
    try std.testing.expectEqualStrings(
        "-Dtarget=x86_64-freebsd",
        freebsd[0].argv[2],
    );
}
