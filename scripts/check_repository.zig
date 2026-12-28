const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const max_text_bytes: usize = 4 * 1024 * 1024;
const max_walk_depth: usize = 32;
const max_walk_entries: usize = 50_000;

const Mode = enum {
    pre_commit,
    typos,
    structure,
    deny,
    version_guard,
};

const ApprovedDependency = struct {
    name: []const u8 = "",
    package: []const u8 = "",
    url: []const u8 = "",
    hash: []const u8 = "",
    license: []const u8 = "",
};

const Policy = struct {
    schema_version: u32 = 0,
    package_directory_prefix: []const u8 = "",
    package_symbol_prefix: []const u8 = "",
    package_module_prefix: []const u8 = "",
    forbidden_package_tokens: []const []const u8 = &.{},
    approved_packages: []const []const u8 = &.{},
    pure_protocol_packages: []const []const u8 = &.{},
    required_package_files: []const []const u8 = &.{},
    allowed_package_entries: []const []const u8 = &.{},
    allowed_src_extensions: []const []const u8 = &.{},
    allowed_test_extensions: []const []const u8 = &.{},
    forbidden_native_extensions: []const []const u8 = &.{},
    forbidden_package_path_components: []const []const u8 = &.{},
    approved_dependencies: []const ApprovedDependency = &.{},

    fn deinit(self: *Policy, allocator: Allocator) void {
        freeStrings(allocator, self.forbidden_package_tokens);
        freeStrings(allocator, self.approved_packages);
        freeStrings(allocator, self.pure_protocol_packages);
        freeStrings(allocator, self.required_package_files);
        freeStrings(allocator, self.allowed_package_entries);
        freeStrings(allocator, self.allowed_src_extensions);
        freeStrings(allocator, self.allowed_test_extensions);
        freeStrings(allocator, self.forbidden_native_extensions);
        freeStrings(allocator, self.forbidden_package_path_components);
        if (self.approved_dependencies.len != 0) {
            allocator.free(self.approved_dependencies);
        }
        self.* = undefined;
    }
};

const FsEntry = struct {
    path: []u8,
    kind: Io.File.Kind,
};

const Dependency = struct {
    key: []const u8,
    url: ?[]const u8 = null,
    hash: ?[]const u8 = null,
    path: ?[]const u8 = null,
    git: bool = false,
};

const Manifest = struct {
    name: ?[]const u8 = null,
    version: ?[]const u8 = null,
    paths: []const []const u8 = &.{},
    dependencies: []const Dependency = &.{},

    fn deinit(self: *Manifest, allocator: Allocator) void {
        allocator.free(self.paths);
        allocator.free(self.dependencies);
    }
};

const Tok = struct {
    tag: std.zig.Token.Tag,
    text: []const u8,
};

const HygieneKind = enum {
    carriage_return,
    missing_final_newline,
    trailing_whitespace,
    conflict_marker,
};

const HygieneIssue = struct {
    line: usize,
    kind: HygieneKind,
};

const ParsedVersion = struct {
    minor: u32,
    patch: u32,
    prerelease: ?u32 = null,
    development: bool = false,
    pub fn isPrerelease(self: ParsedVersion) bool {
        return self.prerelease != null;
    }
};

const VersionError = error{
    InvalidVersion,
    MajorNotZero,
    DevelopmentVersionNotPublishable,
    PublishableMinorRequired,
};

const ReleaseCoordinates = struct {
    package: []const u8,
    version: []const u8,
};

const VersionGuardOptions = struct {
    package: ?[]const u8 = null,
    version: ?[]const u8 = null,
    tag: ?[]const u8 = null,
    release: bool = false,
};

const DenyOptions = struct {
    release_package: ?[]const u8 = null,
};

const PackageAuditOptions = struct {
    release: bool = false,
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();

    const mode_text = args.next() orelse "pre-commit";
    const mode = parseMode(mode_text) orelse {
        std.debug.print("unknown check mode: {s}\n", .{mode_text});
        std.process.exit(2);
    };

    var version_options: VersionGuardOptions = .{};
    var deny_options: DenyOptions = .{};
    if (mode == .version_guard) {
        version_options = parseVersionGuardArgs(&args) catch |err| {
            std.debug.print("invalid version-guard arguments: {t}\n", .{err});
            std.process.exit(2);
        };
    } else if (mode == .deny) {
        deny_options = parseDenyArgs(&args) catch |err| {
            std.debug.print("invalid deny arguments: {t}\n", .{err});
            std.process.exit(2);
        };
    } else if (args.next() != null) {
        std.debug.print("unexpected argument for mode {s}\n", .{mode_text});
        std.process.exit(2);
    }

    runCheck(init.io, allocator, mode, version_options, deny_options) catch |err| {
        std.debug.print("repository check failed ({s}): {t}\n", .{
            mode_text,
            err,
        });
        std.process.exit(1);
    };
}

fn parseMode(text: []const u8) ?Mode {
    if (std.mem.eql(u8, text, "pre-commit")) return .pre_commit;
    if (std.mem.eql(u8, text, "typos")) return .typos;
    if (std.mem.eql(u8, text, "structure")) return .structure;
    if (std.mem.eql(u8, text, "deny")) return .deny;
    if (std.mem.eql(u8, text, "version-guard")) return .version_guard;
    return null;
}

fn parseVersionGuardArgs(
    args: *std.process.Args.Iterator,
) !VersionGuardOptions {
    var options: VersionGuardOptions = .{};
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--package")) {
            options.package = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--version")) {
            options.version = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--tag")) {
            options.tag = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--release")) {
            options.release = true;
        } else {
            return error.InvalidArguments;
        }
    }
    if (options.tag != null) {
        if (options.package != null or options.version != null) {
            return error.InvalidArguments;
        }
    } else if (options.package == null or options.version == null) {
        return error.InvalidArguments;
    }
    return options;
}

fn parseDenyArgs(args: *std.process.Args.Iterator) !DenyOptions {
    var options: DenyOptions = .{};
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--release-package")) {
            if (options.release_package != null) {
                return error.InvalidArguments;
            }
            options.release_package = args.next() orelse
                return error.InvalidArguments;
        } else {
            return error.InvalidArguments;
        }
    }
    return options;
}

fn runCheck(
    io: Io,
    allocator: Allocator,
    mode: Mode,
    version_options: VersionGuardOptions,
    deny_options: DenyOptions,
) !void {
    switch (mode) {
        .pre_commit => try runPreCommit(io, allocator),
        .typos => try runTypos(io, allocator),
        .structure => try runStructure(io, allocator),
        .deny => try runDeny(io, allocator, deny_options),
        .version_guard => try runVersionGuard(
            io,
            allocator,
            version_options,
        ),
    }
}

fn runPreCommit(io: Io, allocator: Allocator) !void {
    var entries: std.ArrayListUnmanaged(FsEntry) = .empty;
    defer freeEntries(allocator, &entries);
    try collectRepositoryEntries(allocator, io, &entries, true);
    std.mem.sort(FsEntry, entries.items, {}, fsEntryLess);

    var checked: usize = 0;
    for (entries.items) |entry| {
        if (entry.kind != .file or !isTextCandidate(entry.path)) continue;
        const data = try readFile(allocator, io, entry.path);
        defer allocator.free(data);
        if (std.mem.indexOfScalar(u8, data, 0) != null) continue;
        checked += 1;
        const is_markdown = std.mem.endsWith(u8, entry.path, ".md");
        if (findHygieneIssue(data, is_markdown)) |issue| {
            std.debug.print("{s}:{d}: {s}\n", .{
                entry.path,
                issue.line,
                @tagName(issue.kind),
            });
            return error.PreCommitHygieneFailed;
        }
    }
    std.debug.print("pre-commit equivalent checks passed ({d} files).\n", .{
        checked,
    });
}

fn runTypos(io: Io, allocator: Allocator) !void {
    const config_text = try readFile(allocator, io, "_typos.toml");
    defer allocator.free(config_text);
    const typo_words = try parseTypoWords(allocator, config_text);
    defer allocator.free(typo_words);

    var entries: std.ArrayListUnmanaged(FsEntry) = .empty;
    defer freeEntries(allocator, &entries);
    try collectRepositoryEntries(allocator, io, &entries, true);
    std.mem.sort(FsEntry, entries.items, {}, fsEntryLess);

    var matches: usize = 0;
    for (entries.items) |entry| {
        if (entry.kind != .file or !isTextCandidate(entry.path)) continue;
        if (std.mem.eql(u8, entry.path, "_typos.toml")) continue;
        const data = try readFile(allocator, io, entry.path);
        defer allocator.free(data);
        if (std.mem.indexOfScalar(u8, data, 0) != null) continue;

        var line_number: usize = 1;
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |line| : (line_number += 1) {
            for (typo_words) |typo| {
                if (findTypoInLine(line, typo) != null) {
                    std.debug.print("{s}:{d}: typo found: {s}\n", .{
                        entry.path,
                        line_number,
                        typo,
                    });
                    matches += 1;
                }
            }
        }
    }
    if (matches != 0) return error.TyposFound;
    std.debug.print("typos check passed.\n", .{});
}

fn runStructure(io: Io, allocator: Allocator) !void {
    const policy_text = try readFile(allocator, io, "policy/deny.toml");
    defer allocator.free(policy_text);
    var policy = try parsePolicy(allocator, policy_text);
    defer policy.deinit(allocator);
    try validatePolicy(&policy);

    const required_governance_files = [_][]const u8{
        "README.md",
        "ARCHITECTURE.md",
        "ROADMAP.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODEOWNERS",
        "policy/deny.toml",
        "_typos.toml",
        ".pre-commit-config.yaml",
        ".github/dependabot.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "docs/adr/0006-package-naming-and-dependency-boundaries.md",
        "docs/adr/0007-version-tag-and-release-governance.md",
        "docs/adr/0008-std-crypto-and-tls-direction.md",
        "docs/adr/0009-github-cicd-repository-rules-and-supply-chain.md",
        "docs/adr/0010-lifecycle-registry-and-phase-closeout.md",
        "docs/adr/0011-package-boundary-consolidation.md",
        "docs/adr/0012-package-scope-and-capability-boundaries.md",
        "docs/governance/github-repository-rules.md",
        "docs/governance/project-lifecycle.md",
        "docs/governance/phase-5-closeout.md",
        "docs/governance/lifecycle.json",
        "scripts/check_lifecycle.zig",
    };
    for (required_governance_files) |path| {
        try requireNonEmptyFile(allocator, io, path);
    }

    try checkWorkflowPins(allocator, io);
    const packages = try findPackages(allocator, io, &policy);
    defer freeStrings(allocator, packages);

    for (packages) |package_name| {
        try validatePackageIdentity(io, allocator, &policy, package_name);
    }
    std.debug.print("structure audit passed ({d} packages).\n", .{
        packages.len,
    });
}

fn runDeny(io: Io, allocator: Allocator, options: DenyOptions) !void {
    const policy_text = try readFile(allocator, io, "policy/deny.toml");
    defer allocator.free(policy_text);
    var policy = try parsePolicy(allocator, policy_text);
    defer policy.deinit(allocator);
    try validatePolicy(&policy);

    try requireNoSubmodules(io);
    const packages = try findPackages(allocator, io, &policy);
    defer freeStrings(allocator, packages);
    if (options.release_package) |release_name| {
        if (!isListed(packages, release_name)) {
            std.debug.print("{s}: release package not discovered\n", .{
                release_name,
            });
            return error.PackageNotFound;
        }
        if (!isListed(policy.approved_packages, release_name) or
            !isListed(policy.pure_protocol_packages, release_name))
        {
            std.debug.print("{s}: release target is not an approved pure package\n", .{
                release_name,
            });
            return error.UnapprovedPackage;
        }
    }
    for (packages) |package_name| {
        const is_release_target = if (options.release_package) |name|
            std.mem.eql(u8, name, package_name)
        else
            false;
        try auditPackage(io, allocator, &policy, package_name, .{
            .release = is_release_target,
        });
    }

    if (packages.len == 0) {
        std.debug.print("no packages discovered; deny audit passed.\n", .{});
    } else if (options.release_package) |release_name| {
        std.debug.print(
            "release deny audit passed for {s} ({d} packages).\n",
            .{ release_name, packages.len },
        );
    } else {
        std.debug.print("deny audit passed ({d} packages).\n", .{
            packages.len,
        });
    }
}

fn runVersionGuard(
    io: Io,
    allocator: Allocator,
    options: VersionGuardOptions,
) !void {
    const policy_text = try readFile(allocator, io, "policy/deny.toml");
    defer allocator.free(policy_text);
    var policy = try parsePolicy(allocator, policy_text);
    defer policy.deinit(allocator);
    try validatePolicy(&policy);

    var package_name: []const u8 = undefined;
    var version_text: []const u8 = undefined;
    if (options.tag) |tag| {
        const coordinates = parseReleaseTag(tag) orelse
            return error.InvalidReleaseTag;
        package_name = coordinates.package;
        version_text = coordinates.version;
    } else {
        package_name = options.package.?;
        version_text = options.version.?;
    }
    if (!isListed(policy.approved_packages, package_name)) {
        std.debug.print("{s}: package is not approved\n", .{package_name});
        return error.UnapprovedPackage;
    }
    if (!isListed(policy.pure_protocol_packages, package_name)) {
        std.debug.print("{s}: batch-0 package is not a pure protocol package\n", .{
            package_name,
        });
        return error.UnapprovedPackage;
    }

    const parsed_version = validateVersion(version_text, options.release) catch |err| {
        std.debug.print("{s}: version {s} rejected: {t}\n", .{
            package_name,
            version_text,
            err,
        });
        return err;
    };
    if (options.release and parsed_version.development) {
        return error.DevelopmentVersionNotPublishable;
    }

    const manifest_path = try pathJoin(
        allocator,
        &.{ "packages", package_name, "build.zig.zon" },
    );
    defer allocator.free(manifest_path);
    const manifest_source = try readManifestSource(allocator, io, manifest_path);
    defer allocator.free(manifest_source);
    var manifest = try parseManifest(allocator, manifest_source);
    defer manifest.deinit(allocator);
    const manifest_version = manifest.version orelse
        return error.InvalidManifest;
    if (!std.mem.eql(u8, manifest_version, version_text)) {
        std.debug.print("{s}: manifest version {s} != requested {s}\n", .{
            package_name,
            manifest_version,
            version_text,
        });
        return error.VersionMismatch;
    }
    const expected_symbol = try packageSymbol(allocator, package_name);
    defer allocator.free(expected_symbol);
    const manifest_name = manifest.name orelse return error.InvalidManifest;
    if (!std.mem.eql(u8, manifest_name, expected_symbol)) {
        std.debug.print("{s}: manifest symbol .{s} != .{s}\n", .{
            package_name,
            manifest_name,
            expected_symbol,
        });
        return error.PackageNameMismatch;
    }

    const changelog_path = try pathJoin(
        allocator,
        &.{ "packages", package_name, "CHANGELOG.md" },
    );
    defer allocator.free(changelog_path);
    const changelog = try readFile(allocator, io, changelog_path);
    defer allocator.free(changelog);
    if (!changelogContainsVersion(changelog, version_text)) {
        std.debug.print("{s}: CHANGELOG.md lacks version {s}\n", .{
            package_name,
            version_text,
        });
        return error.MissingChangelogVersion;
    }

    if (parsed_version.isPrerelease()) {
        std.debug.print(
            "version guard passed: {s} {s} (prerelease)\n",
            .{ package_name, version_text },
        );
    } else {
        std.debug.print("version guard passed: {s} {s}\n", .{
            package_name,
            version_text,
        });
    }
}

fn validatePackageIdentity(
    io: Io,
    allocator: Allocator,
    policy: *const Policy,
    package_name: []const u8,
) !void {
    const symbol = try packageSymbol(allocator, package_name);
    defer allocator.free(symbol);
    const module_name = try packageModuleName(allocator, package_name);
    defer allocator.free(module_name);

    const manifest_path = try pathJoin(
        allocator,
        &.{ "packages", package_name, "build.zig.zon" },
    );
    defer allocator.free(manifest_path);
    const manifest_source = try readManifestSource(allocator, io, manifest_path);
    defer allocator.free(manifest_source);
    var manifest = try parseManifest(allocator, manifest_source);
    defer manifest.deinit(allocator);
    const manifest_name = manifest.name orelse return error.InvalidManifest;
    if (!std.mem.eql(u8, manifest_name, symbol)) {
        std.debug.print("{s}: manifest symbol .{s} != .{s}\n", .{
            package_name,
            manifest_name,
            symbol,
        });
        return error.PackageNameMismatch;
    }
    if (manifest.version) |version| {
        _ = validateVersion(version, false) catch |err| {
            std.debug.print("{s}: invalid manifest version {s}: {t}\n", .{
                package_name,
                version,
                err,
            });
            return err;
        };
    } else {
        return error.InvalidManifest;
    }

    const build_path = try pathJoin(
        allocator,
        &.{ "packages", package_name, "build.zig" },
    );
    defer allocator.free(build_path);
    const build_text = try readFile(allocator, io, build_path);
    defer allocator.free(build_text);
    const expected_module = try allocator.print(
        "addModule(\"{s}\"",
        .{module_name},
    );
    defer allocator.free(expected_module);
    if (std.mem.indexOf(u8, build_text, expected_module) == null) {
        std.debug.print("{s}: build.zig lacks module {s}\n", .{
            package_name,
            module_name,
        });
        return error.ModuleNameMismatch;
    }
    _ = policy;
}

fn auditPackage(
    io: Io,
    allocator: Allocator,
    policy: *const Policy,
    package_name: []const u8,
    audit_options: PackageAuditOptions,
) !void {
    const package_path = try pathJoin(allocator, &.{ "packages", package_name });
    defer allocator.free(package_path);
    var entries: std.ArrayListUnmanaged(FsEntry) = .empty;
    defer freeEntries(allocator, &entries);
    try collectDirectoryEntries(
        allocator,
        io,
        package_path,
        &entries,
        true,
        0,
    );
    std.mem.sort(FsEntry, entries.items, {}, fsEntryLess);

    for (entries.items) |entry| {
        const relative = entry.path[package_path.len + 1 ..];
        const top_level = pathTopLevel(relative);
        if (!isListed(policy.allowed_package_entries, top_level)) {
            std.debug.print("{s}: disallowed package entry {s}\n", .{
                package_name,
                relative,
            });
            return error.UnexpectedPackageEntry;
        }
        if (entry.kind != .file and entry.kind != .directory) {
            std.debug.print("{s}: symlink or special file not allowed: {s}\n", .{
                package_name,
                relative,
            });
            return error.SymlinkNotAllowed;
        }
        if (containsPathComponent(policy.forbidden_package_path_components, relative)) {
            std.debug.print("{s}: forbidden path component in {s}\n", .{
                package_name,
                relative,
            });
            return error.ForbiddenPackagePath;
        }
        if (entry.kind == .directory) continue;

        if (std.mem.eql(u8, top_level, "src")) {
            if (!hasAllowedExtension(policy.allowed_src_extensions, relative)) {
                std.debug.print("{s}: disallowed src file {s}\n", .{
                    package_name,
                    relative,
                });
                return error.ForbiddenFileType;
            }
        } else if (std.mem.eql(u8, top_level, "tests")) {
            if (!hasAllowedExtension(policy.allowed_test_extensions, relative)) {
                std.debug.print("{s}: disallowed test file {s}\n", .{
                    package_name,
                    relative,
                });
                return error.ForbiddenFileType;
            }
        } else if (!std.mem.eql(u8, top_level, relative)) {
            std.debug.print("{s}: file not allowed inside top-level file {s}\n", .{
                package_name,
                relative,
            });
            return error.UnexpectedPackageEntry;
        }
        if (hasForbiddenNativeExtension(
            policy.forbidden_native_extensions,
            relative,
        )) {
            std.debug.print("{s}: forbidden native/binary file {s}\n", .{
                package_name,
                relative,
            });
            return error.ForbiddenFileType;
        }
    }

    for (policy.required_package_files) |required_name| {
        const full_required = try pathJoin(
            allocator,
            &.{ package_path, required_name },
        );
        defer allocator.free(full_required);
        try requireNonEmptyFile(allocator, io, full_required);
    }

    const manifest_path = try pathJoin(
        allocator,
        &.{ package_path, "build.zig.zon" },
    );
    defer allocator.free(manifest_path);
    const manifest_source = try readManifestSource(allocator, io, manifest_path);
    defer allocator.free(manifest_source);
    var manifest = try parseManifest(allocator, manifest_source);
    defer manifest.deinit(allocator);

    for (policy.required_package_files) |required_name| {
        var present = false;
        for (manifest.paths) |manifest_path_entry| {
            if (std.mem.eql(u8, manifest_path_entry, required_name)) {
                present = true;
                break;
            }
        }
        if (!present) {
            std.debug.print("{s}: build.zig.zon .paths missing {s}\n", .{
                package_name,
                required_name,
            });
            return error.ManifestPathsIncomplete;
        }
    }

    for (manifest.dependencies) |dependency| {
        try auditPackageDependency(
            io,
            allocator,
            policy,
            package_name,
            dependency,
            audit_options,
        );
    }
}

fn auditPackageDependency(
    io: Io,
    allocator: Allocator,
    policy: *const Policy,
    package_name: []const u8,
    dependency: Dependency,
    audit_options: PackageAuditOptions,
) !void {
    if (dependency.git) {
        std.debug.print("{s}: git dependency forbidden: {s}\n", .{
            package_name,
            dependency.key,
        });
        return error.ForbiddenDependency;
    }
    if (dependency.path) |path| {
        if (audit_options.release) {
            std.debug.print("{s}: path dependency forbidden for release: {s}\n", .{
                package_name,
                dependency.key,
            });
            return error.ForbiddenDependency;
        }
        if (dependency.url != null or dependency.hash != null) {
            std.debug.print("{s}: mixed path/url dependency forbidden: {s}\n", .{
                package_name,
                dependency.key,
            });
            return error.InvalidWorkspaceDependency;
        }
        try auditWorkspaceDependency(
            io,
            allocator,
            policy,
            package_name,
            dependency.key,
            path,
        );
        return;
    }
    const url = dependency.url orelse {
        std.debug.print("{s}: dependency lacks URL: {s}\n", .{
            package_name,
            dependency.key,
        });
        return error.DependencyMissingUrl;
    };
    const hash = dependency.hash orelse {
        std.debug.print("{s}: dependency lacks fixed hash: {s}\n", .{
            package_name,
            dependency.key,
        });
        return error.DependencyMissingHash;
    };
    if (!isApprovedDependency(policy, dependency.key, url, hash)) {
        std.debug.print("{s}: unapproved dependency {s} {s}\n", .{
            package_name,
            dependency.key,
            url,
        });
        return error.UnapprovedDependency;
    }
}

fn auditWorkspaceDependency(
    io: Io,
    allocator: Allocator,
    policy: *const Policy,
    package_name: []const u8,
    dependency_key: []const u8,
    dependency_path: []const u8,
) !void {
    const target_package = packageForDependencyKey(policy, dependency_key) orelse {
        std.debug.print("{s}: workspace dependency {s} is not approved\n", .{
            package_name,
            dependency_key,
        });
        return error.UnapprovedDependency;
    };
    if (std.mem.eql(u8, target_package, package_name)) {
        std.debug.print("{s}: self workspace dependency forbidden: {s}\n", .{
            package_name,
            dependency_key,
        });
        return error.InvalidWorkspaceDependency;
    }
    if (!isCanonicalWorkspaceDependencyPath(
        dependency_path,
        target_package,
    )) {
        std.debug.print(
            "{s}: workspace path {s} must be ../{s}\n",
            .{ package_name, dependency_path, target_package },
        );
        return error.InvalidWorkspaceDependency;
    }
    const target_manifest_path = try pathJoin(
        allocator,
        &.{ "packages", target_package, "build.zig.zon" },
    );
    defer allocator.free(target_manifest_path);
    const target_source = readManifestSource(
        allocator,
        io,
        target_manifest_path,
    ) catch |err| {
        std.debug.print(
            "{s}: workspace dependency target unavailable: {s}\n",
            .{ package_name, target_manifest_path },
        );
        return err;
    };
    defer allocator.free(target_source);
    var target_manifest = try parseManifest(allocator, target_source);
    defer target_manifest.deinit(allocator);
    const target_name = target_manifest.name orelse
        return error.InvalidManifest;
    if (!std.mem.eql(u8, target_name, dependency_key)) {
        std.debug.print(
            "{s}: workspace key {s} does not match target manifest .{s}\n",
            .{ package_name, dependency_key, target_name },
        );
        return error.PackageNameMismatch;
    }
}

fn packageForDependencyKey(
    policy: *const Policy,
    key: []const u8,
) ?[]const u8 {
    if (!std.mem.startsWith(u8, key, "rivulet_")) return null;
    for (policy.approved_packages) |candidate| {
        if (!isListed(policy.pure_protocol_packages, candidate)) continue;
        if (packageMatchesDependencyKey(candidate, key)) return candidate;
    }
    return null;
}

fn isCanonicalWorkspaceDependencyPath(
    path: []const u8,
    target_package: []const u8,
) bool {
    if (!std.mem.startsWith(u8, path, "../")) return false;
    return std.mem.eql(u8, path[3..], target_package);
}

fn isApprovedDependency(
    policy: *const Policy,
    key: []const u8,
    url: []const u8,
    hash: []const u8,
) bool {
    for (policy.approved_dependencies) |approved| {
        if (!std.mem.eql(u8, approved.name, key)) continue;
        if (!std.mem.eql(u8, approved.url, url)) continue;
        if (!std.mem.eql(u8, approved.hash, hash)) continue;
        if (!isListed(policy.pure_protocol_packages, approved.package)) {
            continue;
        }
        if (!packageMatchesDependencyKey(approved.package, approved.name)) {
            continue;
        }
        if (!std.mem.startsWith(u8, approved.url, "https://")) continue;
        if (!isValidPackageHash(approved.hash)) continue;
        return true;
    }
    return false;
}

fn isValidPackageHash(hash: []const u8) bool {
    if (hash.len < 20 or hash.len > 160) return false;
    for (hash) |byte| {
        const valid = std.ascii.isAlphanumeric(byte) or
            byte == '_' or byte == '-' or byte == '.' or byte == '+';
        if (!valid) return false;
    }
    return true;
}

fn packageMatchesDependencyKey(
    package_name: []const u8,
    dependency_key: []const u8,
) bool {
    if (!std.mem.startsWith(u8, package_name, "rivulet-")) return false;
    if (!std.mem.startsWith(u8, dependency_key, "rivulet_")) return false;
    const package_suffix = package_name["rivulet-".len..];
    const key_suffix = dependency_key["rivulet_".len..];
    if (package_suffix.len != key_suffix.len) return false;
    for (package_suffix, key_suffix) |package_byte, key_byte| {
        const expected = if (package_byte == '-') '_' else package_byte;
        if (expected != key_byte) return false;
    }
    return true;
}

fn validatePolicy(policy: *const Policy) !void {
    if (policy.schema_version != 1) return error.InvalidPolicy;
    if (!std.mem.eql(
        u8,
        policy.package_directory_prefix,
        "packages/rivulet-",
    )) return error.InvalidPolicy;
    if (!std.mem.eql(u8, policy.package_symbol_prefix, "rivulet_")) {
        return error.InvalidPolicy;
    }
    if (!std.mem.eql(u8, policy.package_module_prefix, "rivulet_")) {
        return error.InvalidPolicy;
    }
    if (policy.approved_packages.len == 0 or
        policy.pure_protocol_packages.len == 0 or
        policy.required_package_files.len == 0 or
        policy.allowed_package_entries.len == 0 or
        policy.forbidden_package_tokens.len == 0)
    {
        return error.InvalidPolicy;
    }
    for (policy.pure_protocol_packages) |name| {
        if (!isListed(policy.approved_packages, name)) {
            return error.InvalidPolicy;
        }
    }
    for (policy.required_package_files) |name| {
        if (!isListed(policy.allowed_package_entries, name)) {
            return error.InvalidPolicy;
        }
    }
    for (policy.approved_packages) |name| {
        try validatePackageName(policy, name);
    }
    for (policy.approved_dependencies) |dependency| {
        if (dependency.name.len == 0 or
            dependency.package.len == 0 or
            dependency.url.len == 0 or
            dependency.hash.len == 0 or
            dependency.license.len == 0)
        {
            return error.InvalidPolicy;
        }
        if (!isListed(policy.pure_protocol_packages, dependency.package)) {
            return error.InvalidPolicy;
        }
        if (!isValidPackageHash(dependency.hash)) {
            return error.InvalidPolicy;
        }
    }
}

fn validatePackageName(
    policy: *const Policy,
    package_name: []const u8,
) !void {
    const prefix = "rivulet-";
    if (!std.mem.startsWith(u8, package_name, prefix)) {
        return error.InvalidPackageName;
    }
    if (package_name.len == prefix.len) return error.InvalidPackageName;
    var segments = std.mem.splitScalar(
        u8,
        package_name[prefix.len..],
        '-',
    );
    while (segments.next()) |segment| {
        if (segment.len == 0) return error.InvalidPackageName;
        for (segment) |byte| {
            if (!std.ascii.isAlphanumeric(byte)) {
                return error.InvalidPackageName;
            }
        }
        for (policy.forbidden_package_tokens) |forbidden| {
            if (std.ascii.eqlIgnoreCase(segment, forbidden)) {
                std.debug.print(
                    "{s}: forbidden package name token {s}\n",
                    .{ package_name, forbidden },
                );
                return error.ForbiddenPackageName;
            }
        }
    }
    if (!isListed(policy.approved_packages, package_name)) {
        return error.UnapprovedPackage;
    }
}

fn packageSymbol(
    allocator: Allocator,
    package_name: []const u8,
) ![]u8 {
    return packageNameWithUnderscores(allocator, package_name);
}

fn packageModuleName(
    allocator: Allocator,
    package_name: []const u8,
) ![]u8 {
    return packageNameWithUnderscores(allocator, package_name);
}

fn packageNameWithUnderscores(
    allocator: Allocator,
    package_name: []const u8,
) ![]u8 {
    const result = try allocator.dupe(u8, package_name);
    for (result) |*byte| {
        if (byte.* == '-') byte.* = '_';
    }
    return result;
}

fn findPackages(
    allocator: Allocator,
    io: Io,
    policy: *const Policy,
) ![]const []const u8 {
    var packages: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (packages.items) |name| allocator.free(name);
        packages.deinit(allocator);
    }
    var dir = std.Io.Dir.cwd().openDir(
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
        if (std.mem.eql(u8, entry.name, ".") or
            std.mem.eql(u8, entry.name, ".."))
        {
            continue;
        }
        if (entry.kind != .directory) {
            std.debug.print("packages/{s}: non-directory entry forbidden\n", .{
                entry.name,
            });
            return error.UnexpectedPackageEntry;
        }
        try validatePackageName(policy, entry.name);
        try packages.append(allocator, try allocator.dupe(u8, entry.name));
    }
    std.mem.sort([]const u8, packages.items, {}, stringLess);
    return packages.toOwnedSlice(allocator);
}

fn checkWorkflowPins(allocator: Allocator, io: Io) !void {
    const workflow_paths = [_][]const u8{
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    };
    for (workflow_paths) |path| {
        const text = try readFile(allocator, io, path);
        defer allocator.free(text);
        if (std.mem.indexOf(u8, text, "--clobber") != null) {
            std.debug.print("{s}: clobber upload is forbidden\n", .{path});
            return error.ForbiddenWorkflowClobber;
        }
        if (std.mem.indexOf(
            u8,
            text,
            "permissions:\n  contents: read",
        ) == null) {
            std.debug.print("{s}: top-level read-only permissions required\n", .{
                path,
            });
            return error.PermissiveWorkflow;
        }
        if (std.mem.eql(u8, path, ".github/workflows/release.yml")) {
            if (std.mem.indexOf(u8, text, "workflow_dispatch:") == null or
                std.mem.indexOf(u8, text, "environment: package-release") == null or
                std.mem.indexOf(u8, text, "gh release create") == null or
                std.mem.indexOf(u8, text, "--draft") == null or
                std.mem.indexOf(u8, text, "--draft=false") == null or
                std.mem.indexOf(u8, text, "--release-package") == null)
            {
                std.debug.print("{s}: release workflow safeguards incomplete\n", .{
                    path,
                });
                return error.UnsafeReleaseWorkflow;
            }
        }
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            const trimmed = trimSpace(line);
            if (std.mem.startsWith(u8, trimmed, "pull_request_target:")) {
                std.debug.print("{s}: pull_request_target forbidden\n", .{path});
                return error.ForbiddenWorkflowTrigger;
            }
            if (!std.mem.startsWith(u8, trimmed, "uses:")) continue;
            const uses = trimSpace(trimmed["uses:".len..]);
            if (!isPinnedActionUses(uses)) {
                std.debug.print("{s}: action is not pinned: {s}\n", .{
                    path,
                    uses,
                });
                return error.UnpinnedAction;
            }
        }
    }
}

fn isPinnedActionUses(uses: []const u8) bool {
    if (std.mem.startsWith(u8, uses, "./")) return false;
    if (std.mem.startsWith(u8, uses, "docker://")) return false;
    const at = std.mem.indexOfScalar(u8, uses, '@') orelse return false;
    if (at == 0) return false;
    const after = uses[at + 1 ..];
    if (after.len < 40) return false;
    for (after[0..40]) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    if (after.len == 40) return false;
    if (after[40] != ' ' and after[40] != '\t') return false;
    return std.mem.indexOfScalar(u8, after, '#') != null;
}

fn requireNoSubmodules(io: Io) !void {
    const cwd = std.Io.Dir.cwd();
    cwd.access(io, ".gitmodules", .{}) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    return error.SubmoduleDependencyForbidden;
}

fn requireNonEmptyFile(allocator: Allocator, io: Io, path: []const u8) !void {
    const data = readFile(allocator, io, path) catch |err| {
        std.debug.print("{s}: required file unavailable: {t}\n", .{
            path,
            err,
        });
        return err;
    };
    defer allocator.free(data);
    if (data.len == 0) {
        std.debug.print("{s}: required file is empty\n", .{path});
        return error.EmptyRequiredFile;
    }
}

fn readFile(
    allocator: Allocator,
    io: Io,
    path: []const u8,
) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_text_bytes),
    );
}

fn readManifestSource(
    allocator: Allocator,
    io: Io,
    path: []const u8,
) ![:0]u8 {
    return std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        allocator,
        .limited(max_text_bytes),
        .of(u8),
        0,
    );
}

fn collectRepositoryEntries(
    allocator: Allocator,
    io: Io,
    entries: *std.ArrayListUnmanaged(FsEntry),
    skip_ignored: bool,
) !void {
    try collectDirectoryEntries(
        allocator,
        io,
        ".",
        entries,
        skip_ignored,
        0,
    );
}

fn collectDirectoryEntries(
    allocator: Allocator,
    io: Io,
    root_path: []const u8,
    entries: *std.ArrayListUnmanaged(FsEntry),
    skip_ignored: bool,
    depth: usize,
) !void {
    if (depth > max_walk_depth) return error.DirectoryDepthExceeded;
    var dir = try std.Io.Dir.cwd().openDir(
        io,
        root_path,
        .{ .iterate = true, .follow_symlinks = false },
    );
    defer dir.close(io);
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, ".") or
            std.mem.eql(u8, entry.name, ".."))
        {
            continue;
        }
        if (entries.items.len >= max_walk_entries) {
            return error.TooManyRepositoryEntries;
        }
        const path = if (std.mem.eql(u8, root_path, "."))
            try allocator.dupe(u8, entry.name)
        else
            try allocator.print("{s}/{s}", .{ root_path, entry.name });
        if (skip_ignored and entry.kind == .directory and
            shouldSkipIgnoredPath(path))
        {
            allocator.free(path);
            continue;
        }
        try entries.append(allocator, .{
            .path = path,
            .kind = entry.kind,
        });
        if (entry.kind == .directory) {
            try collectDirectoryEntries(
                allocator,
                io,
                path,
                entries,
                skip_ignored,
                depth + 1,
            );
        }
    }
}

fn freeEntries(
    allocator: Allocator,
    entries: *std.ArrayListUnmanaged(FsEntry),
) void {
    for (entries.items) |entry| allocator.free(entry.path);
    entries.deinit(allocator);
}

fn freeStrings(allocator: Allocator, strings: []const []const u8) void {
    for (strings) |item| {
        if (item.len != 0) allocator.free(item);
    }
    if (strings.len != 0) allocator.free(strings);
}

fn fsEntryLess(_: void, left: FsEntry, right: FsEntry) bool {
    return std.mem.lessThan(u8, left.path, right.path);
}

fn stringLess(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.lessThan(u8, left, right);
}

fn shouldSkipIgnoredPath(path: []const u8) bool {
    const names = [_][]const u8{
        ".git",
        ".zig-cache",
        "zig-out",
        "upstream",
        ".playwright-mcp",
        "node_modules",
    };
    for (names) |name| {
        if (std.mem.eql(u8, path, name) or
            std.mem.endsWith(u8, path, name) and
                path.len > name.len and
                path[path.len - name.len - 1] == '/')
        {
            return true;
        }
    }
    return std.mem.eql(u8, path, "research/vendor") or
        std.mem.startsWith(u8, path, "research/vendor/");
}

fn isTextCandidate(path: []const u8) bool {
    const basename = std.fs.path.basename(path);
    const basenames = [_][]const u8{
        "CODEOWNERS",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    };
    for (basenames) |candidate| {
        if (std.mem.eql(u8, basename, candidate)) return true;
    }
    const extension = std.fs.path.extension(path);
    const extensions = [_][]const u8{
        ".zig",
        ".zon",
        ".md",
        ".txt",
        ".yml",
        ".yaml",
        ".toml",
        ".json",
        ".sh",
    };
    for (extensions) |candidate| {
        if (std.ascii.eqlIgnoreCase(extension, candidate)) return true;
    }
    return false;
}

fn findHygieneIssue(text: []const u8, is_markdown: bool) ?HygieneIssue {
    if (text.len == 0) return null;
    if (text[text.len - 1] != '\n') {
        return .{
            .line = countLines(text),
            .kind = .missing_final_newline,
        };
    }
    var line_number: usize = 1;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| : (line_number += 1) {
        if (std.mem.indexOfScalar(u8, line, '\r') != null) {
            return .{ .line = line_number, .kind = .carriage_return };
        }
        if (isConflictMarker(line)) {
            return .{ .line = line_number, .kind = .conflict_marker };
        }
        var end = line.len;
        while (end > 0 and (line[end - 1] == ' ' or line[end - 1] == '\t')) {
            end -= 1;
        }
        const trailing = line.len - end;
        if (trailing == 0) continue;
        if (is_markdown and trailing == 2 and end > 0 and
            line[end - 1] != ' ' and line[end - 1] != '\t')
        {
            continue;
        }
        return .{ .line = line_number, .kind = .trailing_whitespace };
    }
    return null;
}

fn countLines(text: []const u8) usize {
    var count: usize = 1;
    for (text) |byte| {
        if (byte == '\n') count += 1;
    }
    return count;
}

fn isConflictMarker(line: []const u8) bool {
    if (std.mem.eql(u8, line, "=======")) return true;
    if (std.mem.startsWith(u8, line, "<<<<<<< ") or
        std.mem.startsWith(u8, line, ">>>>>>> ") or
        std.mem.startsWith(u8, line, "||||||| "))
    {
        return true;
    }
    return false;
}

fn parseTypoWords(
    allocator: Allocator,
    text: []const u8,
) ![]const []const u8 {
    var words: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer words.deinit(allocator);
    var in_extend_words = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = trimTomlLine(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[' and line[line.len - 1] == ']') {
            in_extend_words = std.mem.eql(
                u8,
                line,
                "[default.extend-words]",
            );
            continue;
        }
        if (!in_extend_words) continue;
        const equal = std.mem.indexOfScalar(u8, line, '=') orelse
            return error.InvalidTyposConfig;
        const key = try parseTomlString(trimSpace(line[0..equal]));
        try words.append(allocator, key);
    }
    return words.toOwnedSlice(allocator);
}

fn findTypoInLine(line: []const u8, typo: []const u8) ?usize {
    if (typo.len == 0 or typo.len > line.len) return null;
    var index: usize = 0;
    while (index + typo.len <= line.len) : (index += 1) {
        if (!std.ascii.eqlIgnoreCase(
            line[index .. index + typo.len],
            typo,
        )) continue;
        const before_ok = index == 0 or
            !isWordByte(line[index - 1]);
        const after_index = index + typo.len;
        const after_ok = after_index == line.len or
            !isWordByte(line[after_index]);
        if (before_ok and after_ok) return index;
    }
    return null;
}

fn isWordByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn parsePolicy(allocator: Allocator, text: []const u8) !Policy {
    var policy: Policy = .{};
    errdefer policy.deinit(allocator);
    var dependencies: std.ArrayListUnmanaged(ApprovedDependency) = .empty;
    errdefer dependencies.deinit(allocator);
    var in_approved_dependencies = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = trimTomlLine(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        if (std.mem.eql(u8, line, "[[approved_dependencies]]")) {
            try dependencies.append(allocator, .{});
            in_approved_dependencies = true;
            continue;
        }
        if (line[0] == '[' and line[line.len - 1] == ']') {
            return error.UnknownPolicySection;
        }
        const equal = std.mem.indexOfScalar(u8, line, '=') orelse
            return error.InvalidPolicy;
        const key = trimSpace(line[0..equal]);
        var value = trimSpace(line[equal + 1 ..]);
        var joined: std.ArrayListUnmanaged(u8) = .empty;
        defer joined.deinit(allocator);
        if (value.len != 0 and value[0] == '[') {
            try joined.appendSlice(allocator, value);
            while (std.mem.indexOfScalar(u8, joined.items, ']') == null) {
                const next_line = lines.next() orelse
                    return error.InvalidPolicy;
                const trimmed = trimTomlLine(next_line);
                if (trimmed.len == 0 or trimmed[0] == '#') continue;
                try joined.append(allocator, ' ');
                try joined.appendSlice(allocator, trimmed);
            }
            value = joined.items;
        }

        if (in_approved_dependencies) {
            const dep = &dependencies.items[dependencies.items.len - 1];
            if (std.mem.eql(u8, key, "name")) {
                dep.name = try parseTomlString(value);
            } else if (std.mem.eql(u8, key, "package")) {
                dep.package = try parseTomlString(value);
            } else if (std.mem.eql(u8, key, "url")) {
                dep.url = try parseTomlString(value);
            } else if (std.mem.eql(u8, key, "hash")) {
                dep.hash = try parseTomlString(value);
            } else if (std.mem.eql(u8, key, "license")) {
                dep.license = try parseTomlString(value);
            } else {
                return error.InvalidPolicy;
            }
            continue;
        }

        if (std.mem.eql(u8, key, "schema_version")) {
            policy.schema_version = std.fmt.parseInt(u32, value, 10) catch
                return error.InvalidPolicy;
        } else if (std.mem.eql(u8, key, "package_directory_prefix")) {
            policy.package_directory_prefix = try parseTomlString(value);
        } else if (std.mem.eql(u8, key, "package_symbol_prefix")) {
            policy.package_symbol_prefix = try parseTomlString(value);
        } else if (std.mem.eql(u8, key, "package_module_prefix")) {
            policy.package_module_prefix = try parseTomlString(value);
        } else if (std.mem.eql(u8, key, "forbidden_package_tokens")) {
            policy.forbidden_package_tokens = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "approved_packages")) {
            policy.approved_packages = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "pure_protocol_packages")) {
            policy.pure_protocol_packages = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "required_package_files")) {
            policy.required_package_files = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "allowed_package_entries")) {
            policy.allowed_package_entries = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "allowed_src_extensions")) {
            policy.allowed_src_extensions = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "allowed_test_extensions")) {
            policy.allowed_test_extensions = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(u8, key, "forbidden_native_extensions")) {
            policy.forbidden_native_extensions = try parseTomlStringArray(
                allocator,
                value,
            );
        } else if (std.mem.eql(
            u8,
            key,
            "forbidden_package_path_components",
        )) {
            policy.forbidden_package_path_components = try parseTomlStringArray(
                allocator,
                value,
            );
        } else {
            return error.UnknownPolicyKey;
        }
    }
    policy.approved_dependencies = try dependencies.toOwnedSlice(allocator);
    return policy;
}

fn parseTomlStringArray(
    allocator: Allocator,
    value: []const u8,
) ![]const []const u8 {
    const trimmed = trimSpace(value);
    if (trimmed.len < 2 or trimmed[0] != '[' or
        trimmed[trimmed.len - 1] != ']')
    {
        return error.InvalidPolicy;
    }
    var result: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (result.items) |item| allocator.free(item);
        result.deinit(allocator);
    }
    const body = trimmed[1 .. trimmed.len - 1];
    var items = std.mem.splitScalar(u8, body, ',');
    while (items.next()) |raw_item| {
        const item = trimSpace(raw_item);
        if (item.len == 0) continue;
        const parsed = try parseTomlString(item);
        const copy = try allocator.dupe(u8, parsed);
        errdefer allocator.free(copy);
        try result.append(allocator, copy);
    }
    return result.toOwnedSlice(allocator);
}

fn parseTomlString(value: []const u8) ![]const u8 {
    const trimmed = trimSpace(value);
    if (trimmed.len < 2 or trimmed[0] != '"' or
        trimmed[trimmed.len - 1] != '"')
    {
        return error.InvalidPolicy;
    }
    const inner = trimmed[1 .. trimmed.len - 1];
    if (std.mem.indexOfAny(u8, inner, "\\\"") != null) {
        return error.InvalidPolicy;
    }
    return inner;
}

fn trimTomlLine(line: []const u8) []const u8 {
    return trimSpace(std.mem.trimEnd(u8, line, "\r"));
}

fn trimSpace(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t");
}

fn parseManifest(
    allocator: Allocator,
    source: [:0]const u8,
) !Manifest {
    const tokens = try tokenizeZon(allocator, source);
    defer allocator.free(tokens);
    var index: usize = 0;
    if (tokens[0].tag == .period) index = 1;
    if (tokens[index].tag != .l_brace) return error.InvalidManifest;
    index += 1;

    var paths: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer paths.deinit(allocator);
    var dependencies: std.ArrayListUnmanaged(Dependency) = .empty;
    errdefer dependencies.deinit(allocator);
    var manifest: Manifest = .{};
    errdefer allocator.free(manifest.paths);
    errdefer allocator.free(manifest.dependencies);
    manifest.paths = &.{};
    manifest.dependencies = &.{};

    while (index < tokens.len) {
        if (tokens[index].tag == .r_brace) {
            index += 1;
            break;
        }
        if (tokens[index].tag == .comma) {
            index += 1;
            continue;
        }
        if (index + 2 >= tokens.len or
            tokens[index].tag != .period or
            tokens[index + 1].tag != .identifier or
            tokens[index + 2].tag != .equal)
        {
            return error.InvalidManifest;
        }
        const field_name = tokens[index + 1].text;
        index += 3;
        if (std.mem.eql(u8, field_name, "name")) {
            if (index + 1 >= tokens.len or
                tokens[index].tag != .period or
                tokens[index + 1].tag != .identifier)
            {
                return error.InvalidManifest;
            }
            manifest.name = tokens[index + 1].text;
            index += 2;
        } else if (std.mem.eql(u8, field_name, "version")) {
            manifest.version = try manifestString(tokens, index);
            index += 1;
        } else if (std.mem.eql(u8, field_name, "paths")) {
            index = try parseManifestPaths(
                allocator,
                tokens,
                index,
                &paths,
            );
        } else if (std.mem.eql(u8, field_name, "dependencies")) {
            index = try parseManifestDependencies(
                allocator,
                tokens,
                index,
                &dependencies,
            );
        } else {
            index = try skipZonValue(tokens, index);
        }
        if (index < tokens.len and tokens[index].tag == .comma) {
            index += 1;
        }
    }
    if (index >= tokens.len or tokens[index].tag != .eof) {
        return error.InvalidManifest;
    }
    manifest.paths = try paths.toOwnedSlice(allocator);
    manifest.dependencies = try dependencies.toOwnedSlice(allocator);
    return manifest;
}

fn tokenizeZon(
    allocator: Allocator,
    source: [:0]const u8,
) ![]Tok {
    var tokens: std.ArrayListUnmanaged(Tok) = .empty;
    errdefer tokens.deinit(allocator);
    var tokenizer = std.zig.Tokenizer.init(source);
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .invalid) return error.InvalidManifest;
        try tokens.append(allocator, .{
            .tag = token.tag,
            .text = source[token.loc.start..token.loc.end],
        });
        if (token.tag == .eof) break;
    }
    return tokens.toOwnedSlice(allocator);
}

fn parseManifestPaths(
    allocator: Allocator,
    tokens: []const Tok,
    start: usize,
    paths: *std.ArrayListUnmanaged([]const u8),
) !usize {
    var index = start;
    if (index + 1 >= tokens.len or
        tokens[index].tag != .period or
        tokens[index + 1].tag != .l_brace)
    {
        return error.InvalidManifest;
    }
    index += 2;
    while (index < tokens.len and tokens[index].tag != .r_brace) {
        if (tokens[index].tag == .comma) {
            index += 1;
            continue;
        }
        if (tokens[index].tag != .string_literal) {
            return error.InvalidManifest;
        }
        try paths.append(allocator, try decodeZonString(tokens[index].text));
        index += 1;
    }
    if (index >= tokens.len) return error.InvalidManifest;
    return index + 1;
}

fn parseManifestDependencies(
    allocator: Allocator,
    tokens: []const Tok,
    start: usize,
    dependencies: *std.ArrayListUnmanaged(Dependency),
) !usize {
    var index = start;
    if (index + 1 >= tokens.len or
        tokens[index].tag != .period or
        tokens[index + 1].tag != .l_brace)
    {
        return error.InvalidManifest;
    }
    index += 2;
    while (index < tokens.len and tokens[index].tag != .r_brace) {
        if (tokens[index].tag == .comma) {
            index += 1;
            continue;
        }
        if (index + 5 >= tokens.len or
            tokens[index].tag != .period or
            tokens[index + 1].tag != .identifier or
            tokens[index + 2].tag != .equal or
            tokens[index + 3].tag != .period or
            tokens[index + 4].tag != .l_brace)
        {
            return error.InvalidManifest;
        }
        var dependency: Dependency = .{
            .key = tokens[index + 1].text,
        };
        index += 5;
        while (index < tokens.len and tokens[index].tag != .r_brace) {
            if (tokens[index].tag == .comma) {
                index += 1;
                continue;
            }
            if (index + 2 >= tokens.len or
                tokens[index].tag != .period or
                tokens[index + 1].tag != .identifier or
                tokens[index + 2].tag != .equal)
            {
                return error.InvalidManifest;
            }
            const field_name = tokens[index + 1].text;
            index += 3;
            if (std.mem.eql(u8, field_name, "url")) {
                if (dependency.url != null) return error.InvalidManifest;
                dependency.url = try manifestString(tokens, index);
                index += 1;
            } else if (std.mem.eql(u8, field_name, "hash")) {
                if (dependency.hash != null) return error.InvalidManifest;
                dependency.hash = try manifestString(tokens, index);
                index += 1;
            } else if (std.mem.eql(u8, field_name, "path")) {
                if (dependency.path != null) return error.InvalidManifest;
                dependency.path = try manifestString(tokens, index);
                index += 1;
            } else if (std.mem.eql(u8, field_name, "git")) {
                dependency.git = true;
                index = try skipZonValue(tokens, index);
            } else if (std.mem.eql(u8, field_name, "lazy")) {
                index = try skipZonValue(tokens, index);
            } else {
                return error.InvalidManifest;
            }
            if (index < tokens.len and tokens[index].tag == .comma) {
                index += 1;
            }
        }
        if (index >= tokens.len) return error.InvalidManifest;
        try dependencies.append(allocator, dependency);
        index += 1;
        if (index < tokens.len and tokens[index].tag == .comma) {
            index += 1;
        }
    }
    if (index >= tokens.len) return error.InvalidManifest;
    return index + 1;
}

fn manifestString(tokens: []const Tok, index: usize) ![]const u8 {
    if (index >= tokens.len or tokens[index].tag != .string_literal) {
        return error.InvalidManifest;
    }
    return decodeZonString(tokens[index].text);
}

fn decodeZonString(literal: []const u8) ![]const u8 {
    if (literal.len < 2 or literal[0] != '"' or
        literal[literal.len - 1] != '"')
    {
        return error.InvalidManifest;
    }
    const inner = literal[1 .. literal.len - 1];
    if (std.mem.indexOfAny(u8, inner, "\\\"") != null) {
        return error.InvalidManifest;
    }
    return inner;
}

fn skipZonValue(tokens: []const Tok, start: usize) !usize {
    if (start >= tokens.len) return error.InvalidManifest;
    const token = tokens[start];
    if (token.tag == .period) {
        if (start + 1 >= tokens.len) return error.InvalidManifest;
        const next = tokens[start + 1];
        if (next.tag == .l_brace) {
            return skipBalanced(tokens, start + 1, .l_brace, .r_brace);
        }
        if (next.tag == .l_bracket) {
            return skipBalanced(tokens, start + 1, .l_bracket, .r_bracket);
        }
        return start + 2;
    }
    if (token.tag == .l_brace) {
        return skipBalanced(tokens, start, .l_brace, .r_brace);
    }
    if (token.tag == .l_bracket) {
        return skipBalanced(tokens, start, .l_bracket, .r_bracket);
    }
    return start + 1;
}

fn skipBalanced(
    tokens: []const Tok,
    start: usize,
    open: std.zig.Token.Tag,
    close: std.zig.Token.Tag,
) !usize {
    var depth: usize = 0;
    var index = start;
    while (index < tokens.len) : (index += 1) {
        if (tokens[index].tag == open) {
            depth += 1;
        } else if (tokens[index].tag == close) {
            depth -= 1;
            if (depth == 0) return index + 1;
        }
    }
    return error.InvalidManifest;
}

fn validateVersion(
    text: []const u8,
    for_release: bool,
) VersionError!ParsedVersion {
    if (std.mem.eql(u8, text, "0.0.0-dev")) {
        if (for_release) return error.DevelopmentVersionNotPublishable;
        return .{ .minor = 0, .patch = 0, .development = true };
    }
    var base = text;
    var prerelease: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, text, '-')) |dash| {
        base = text[0..dash];
        prerelease = text[dash + 1 ..];
    }
    var parts = std.mem.splitScalar(u8, base, '.');
    const major_text = parts.next() orelse return error.InvalidVersion;
    const minor_text = parts.next() orelse return error.InvalidVersion;
    const patch_text = parts.next() orelse return error.InvalidVersion;
    if (parts.next() != null) return error.InvalidVersion;
    if (!isCanonicalUnsigned(major_text) or
        !isCanonicalUnsigned(minor_text) or
        !isCanonicalUnsigned(patch_text))
    {
        return error.InvalidVersion;
    }
    const major = std.fmt.parseInt(u32, major_text, 10) catch
        return error.InvalidVersion;
    if (major != 0) return error.MajorNotZero;
    const minor = std.fmt.parseInt(u32, minor_text, 10) catch
        return error.InvalidVersion;
    const patch = std.fmt.parseInt(u32, patch_text, 10) catch
        return error.InvalidVersion;
    var prerelease_number: ?u32 = null;
    if (prerelease) |pre| {
        var pre_parts = std.mem.splitScalar(u8, pre, '.');
        const label = pre_parts.next() orelse return error.InvalidVersion;
        const number_text = pre_parts.next() orelse return error.InvalidVersion;
        if (pre_parts.next() != null or
            !std.mem.eql(u8, label, "rc") or
            !isCanonicalUnsigned(number_text))
        {
            return error.InvalidVersion;
        }
        const number = std.fmt.parseInt(u32, number_text, 10) catch
            return error.InvalidVersion;
        if (number == 0) return error.InvalidVersion;
        prerelease_number = number;
    }
    if (for_release and minor == 0) return error.PublishableMinorRequired;
    return .{
        .minor = minor,
        .patch = patch,
        .prerelease = prerelease_number,
    };
}

fn isCanonicalUnsigned(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text.len > 1 and text[0] == '0') return false;
    for (text) |byte| {
        if (!std.ascii.isDigit(byte)) return false;
    }
    return true;
}

fn parseReleaseTag(tag: []const u8) ?ReleaseCoordinates {
    if (!std.mem.startsWith(u8, tag, "rivulet-")) return null;
    const marker = std.mem.lastIndexOf(u8, tag, "-v") orelse return null;
    const package_name = tag[0..marker];
    const version = tag[marker + 2 ..];
    if (package_name.len == 0 or version.len == 0) return null;
    return .{ .package = package_name, .version = version };
}

fn changelogContainsVersion(text: []const u8, version: []const u8) bool {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = trimSpace(raw_line);
        if (!std.mem.startsWith(u8, line, "## ")) continue;
        var value = trimSpace(line[3..]);
        if (value.len != 0 and value[0] == '[') {
            const close = std.mem.indexOfScalar(u8, value, ']') orelse continue;
            value = value[1..close];
        } else if (std.mem.indexOfAny(u8, value, " \t")) |end| {
            value = value[0..end];
        }
        if (std.mem.eql(u8, value, version)) return true;
    }
    return false;
}

fn isListed(list: []const []const u8, value: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, value)) return true;
    }
    return false;
}

fn pathTopLevel(path: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, path, '/')) |slash| return path[0..slash];
    return path;
}

fn containsPathComponent(
    forbidden: []const []const u8,
    path: []const u8,
) bool {
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |component| {
        if (isListed(forbidden, component)) return true;
    }
    return false;
}

fn hasAllowedExtension(
    allowed: []const []const u8,
    path: []const u8,
) bool {
    const extension = std.fs.path.extension(path);
    for (allowed) |allowed_extension| {
        if (std.ascii.eqlIgnoreCase(extension, allowed_extension)) return true;
    }
    return false;
}

fn hasForbiddenNativeExtension(
    forbidden: []const []const u8,
    path: []const u8,
) bool {
    const extension = std.fs.path.extension(path);
    if (extension.len == 0) return false;
    for (forbidden) |forbidden_extension| {
        if (std.ascii.eqlIgnoreCase(extension, forbidden_extension)) return true;
    }
    return false;
}

fn pathJoin(
    allocator: Allocator,
    parts: []const []const u8,
) ![]u8 {
    var result: std.ArrayListUnmanaged(u8) = .empty;
    errdefer result.deinit(allocator);
    for (parts, 0..) |part, index| {
        if (index != 0) try result.append(allocator, '/');
        try result.appendSlice(allocator, part);
    }
    return result.toOwnedSlice(allocator);
}

test "package naming rejects internal layer words and unapproved names" {
    const forbidden = [_][]const u8{ "wire", "codec", "core" };
    try std.testing.expect(containsForbiddenSegment(
        "rivulet-stun-wire",
        &forbidden,
    ));
    try std.testing.expect(containsForbiddenSegment(
        "rivulet-media-core",
        &forbidden,
    ));
    try std.testing.expect(!containsForbiddenSegment(
        "rivulet-ice",
        &forbidden,
    ));
}

fn containsForbiddenSegment(
    package_name: []const u8,
    forbidden: []const []const u8,
) bool {
    const prefix = "rivulet-";
    if (!std.mem.startsWith(u8, package_name, prefix)) return true;
    var segments = std.mem.splitScalar(u8, package_name[prefix.len..], '-');
    while (segments.next()) |segment| {
        if (isListed(forbidden, segment)) return true;
    }
    return false;
}

test "version guard enforces zero major and publishability" {
    try std.testing.expect((try validateVersion("0.1.0", false)).minor == 1);
    try std.testing.expect((try validateVersion("0.1.0-rc.1", true))
        .isPrerelease());
    try std.testing.expectError(
        error.MajorNotZero,
        validateVersion("1.0.0", true),
    );
    try std.testing.expectError(
        error.DevelopmentVersionNotPublishable,
        validateVersion("0.0.0-dev", true),
    );
    try std.testing.expectError(
        error.PublishableMinorRequired,
        validateVersion("0.0.1", true),
    );
    try std.testing.expectError(
        error.InvalidVersion,
        validateVersion("0.1", true),
    );
}

test "release tag parsing keeps prerelease suffix with package" {
    const parsed = parseReleaseTag("rivulet-rtp-h264-v0.1.0-rc.1").?;
    try std.testing.expectEqualStrings("rivulet-rtp-h264", parsed.package);
    try std.testing.expectEqualStrings("0.1.0-rc.1", parsed.version);
    try std.testing.expect(parseReleaseTag("v0.1.0") == null);
    try std.testing.expect(parseReleaseTag("rivulet-rtp-v") == null);
}

test "hygiene rules allow markdown breaks and reject unsafe text" {
    try std.testing.expect(findHygieneIssue("line\n", false) == null);
    try std.testing.expect(findHygieneIssue("line  \n", true) == null);
    try std.testing.expect(findHygieneIssue("line \n", true) != null);
    try std.testing.expect(findHygieneIssue("line\r\n", false) != null);
    try std.testing.expect(findHygieneIssue("no-newline", false) != null);
    try std.testing.expect(findHygieneIssue("<<<<<<< HEAD\n", false) != null);
}

test "typo matching honors word boundaries and case" {
    const typo = "depend" ++ "ancy";
    try std.testing.expect(
        findTypoInLine("The " ++ typo ++ " failed.", typo) != null,
    );
    try std.testing.expect(
        findTypoInLine("DEPEND" ++ "ANCY", typo) != null,
    );
    try std.testing.expect(
        findTypoInLine(typo ++ "_free", typo) == null,
    );
    try std.testing.expect(
        findTypoInLine("pre-" ++ typo, typo) != null,
    );
}

test "manifest parser finds name version paths and dependencies" {
    const source: [:0]const u8 =
        \\.{
        \\    .name = .rivulet_stun,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .rivulet_core = .{
        \\            .url = "https://example.invalid/core.tar.gz",
        \\            .hash = "1220abcdef0123456789abcdef0123456789abcdef",
        \\        },
        \\    },
        \\    .paths = .{ "build.zig", "build.zig.zon", "README.md" },
        \\}
    ;
    var manifest = try parseManifest(std.testing.allocator, source);
    defer manifest.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("rivulet_stun", manifest.name.?);
    try std.testing.expectEqualStrings("0.1.0", manifest.version.?);
    try std.testing.expectEqual(@as(usize, 3), manifest.paths.len);
    try std.testing.expectEqual(@as(usize, 1), manifest.dependencies.len);
    try std.testing.expect(manifest.dependencies[0].url != null);
    try std.testing.expect(manifest.dependencies[0].hash != null);
}

test "manifest parser detects forbidden path and git dependencies" {
    const path_source: [:0]const u8 =
        \\.{ .dependencies = .{ .rivulet_stun = .{ .path = "../rivulet-stun" } } }
    ;
    var path_manifest = try parseManifest(std.testing.allocator, path_source);
    defer path_manifest.deinit(std.testing.allocator);
    try std.testing.expect(path_manifest.dependencies[0].path != null);

    const git_source: [:0]const u8 =
        \\.{ .dependencies = .{ .rivulet_stun = .{ .git = "https://example.invalid/stun.git" } } }
    ;
    var git_manifest = try parseManifest(std.testing.allocator, git_source);
    defer git_manifest.deinit(std.testing.allocator);
    try std.testing.expect(git_manifest.dependencies[0].git);
}

test "workspace dependencies require canonical approved pure protocol siblings" {
    const approved_packages = [_][]const u8{
        "rivulet-ice",
        "rivulet-rtp",
        "rivulet-stun",
    };
    const pure_protocol_packages = [_][]const u8{
        "rivulet-ice",
        "rivulet-stun",
    };
    const policy: Policy = .{
        .approved_packages = &approved_packages,
        .pure_protocol_packages = &pure_protocol_packages,
    };
    try std.testing.expectEqualStrings(
        "rivulet-stun",
        packageForDependencyKey(&policy, "rivulet_stun").?,
    );
    try std.testing.expect(packageForDependencyKey(&policy, "rivulet_rtp") == null);
    try std.testing.expect(packageForDependencyKey(&policy, "rivulet_core") == null);
    try std.testing.expect(isCanonicalWorkspaceDependencyPath(
        "../rivulet-stun",
        "rivulet-stun",
    ));
    try std.testing.expect(!isCanonicalWorkspaceDependencyPath(
        "../rivulet-rtp",
        "rivulet-stun",
    ));
    try std.testing.expect(!isCanonicalWorkspaceDependencyPath(
        "packages/rivulet-stun",
        "rivulet-stun",
    ));
    try std.testing.expect(!isCanonicalWorkspaceDependencyPath(
        "../../rivulet-stun",
        "rivulet-stun",
    ));
    try std.testing.expect(!isCanonicalWorkspaceDependencyPath(
        "/absolute/rivulet-stun",
        "rivulet-stun",
    ));
    try std.testing.expect(!isCanonicalWorkspaceDependencyPath(
        "../rivulet-stun/",
        "rivulet-stun",
    ));
}

test "workflow action pins require full SHA and version comment" {
    try std.testing.expect(isPinnedActionUses(
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
    ));
    try std.testing.expect(!isPinnedActionUses("actions/checkout@v4"));
    try std.testing.expect(!isPinnedActionUses(
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
    ));
    try std.testing.expect(!isPinnedActionUses(
        "mlugg/setup-zig@53fc45b17fe98b52f92ee5ea08ff48a85a3e7eb # v1",
    ));
}

test "deny rules require approved URL hash and safe package files" {
    const approved_dependencies = [_]ApprovedDependency{.{
        .name = "rivulet_stun",
        .package = "rivulet-stun",
        .url = "https://example.invalid/rivulet-stun-0.1.0.tar.gz",
        .hash = "1220abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        .license = "Apache-2.0 OR MIT",
    }};
    const pure_packages = [_][]const u8{"rivulet-stun"};
    const policy: Policy = .{
        .pure_protocol_packages = &pure_packages,
        .approved_dependencies = &approved_dependencies,
    };
    try std.testing.expect(isApprovedDependency(
        &policy,
        "rivulet_stun",
        approved_dependencies[0].url,
        approved_dependencies[0].hash,
    ));
    try std.testing.expect(!isApprovedDependency(
        &policy,
        "rivulet_stun",
        "https://example.invalid/other.tar.gz",
        approved_dependencies[0].hash,
    ));
    try std.testing.expect(!isApprovedDependency(
        &policy,
        "rivulet_stun",
        approved_dependencies[0].url,
        "0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    try std.testing.expect(!isApprovedDependency(
        &policy,
        "rivulet_net",
        approved_dependencies[0].url,
        approved_dependencies[0].hash,
    ));
    try std.testing.expect(isValidPackageHash(
        "rivulet_stun-0.1.0-AQAAAER5AAAiQpi4hofWyc23KI00XipKYgmmZsq4LdcW",
    ));
    try std.testing.expect(!isValidPackageHash("not a valid hash"));

    const forbidden_extensions = [_][]const u8{ ".c", ".S", ".so" };
    try std.testing.expect(hasForbiddenNativeExtension(
        &forbidden_extensions,
        "src/bridge.c",
    ));
    try std.testing.expect(hasForbiddenNativeExtension(
        &forbidden_extensions,
        "src/asm.S",
    ));
    try std.testing.expect(!hasForbiddenNativeExtension(
        &forbidden_extensions,
        "src/stun.zig",
    ));

    const forbidden_components = [_][]const u8{ ".git", ".github", "AGENTS.md" };
    try std.testing.expect(containsPathComponent(
        &forbidden_components,
        ".github/workflows/ci.yml",
    ));
    try std.testing.expect(containsPathComponent(
        &forbidden_components,
        "src/AGENTS.md",
    ));
    try std.testing.expect(!containsPathComponent(
        &forbidden_components,
        "src/stun.zig",
    ));

    const forbidden_tokens = [_][]const u8{ "wire", "codec", "core" };
    const approved_packages = [_][]const u8{ "rivulet-stun", "rivulet-ice" };
    const naming_policy: Policy = .{
        .forbidden_package_tokens = &forbidden_tokens,
        .approved_packages = &approved_packages,
    };
    try validatePackageName(&naming_policy, "rivulet-stun");
    try validatePackageName(&naming_policy, "rivulet-ice");
    try std.testing.expectError(
        error.ForbiddenPackageName,
        validatePackageName(&naming_policy, "rivulet-stun-wire"),
    );
    try std.testing.expectError(
        error.UnapprovedPackage,
        validatePackageName(&naming_policy, "rivulet-rtp"),
    );
}

test "policy parser reads naming registry and dependency approvals" {
    const source =
        \\schema_version = 1
        \\package_directory_prefix = "packages/rivulet-"
        \\package_symbol_prefix = "rivulet_"
        \\package_module_prefix = "rivulet_"
        \\forbidden_package_tokens = ["wire", "codec", "core"]
        \\approved_packages = ["rivulet-stun"]
        \\pure_protocol_packages = ["rivulet-stun"]
        \\required_package_files = ["build.zig", "build.zig.zon"]
        \\allowed_package_entries = ["build.zig", "build.zig.zon", "src"]
        \\allowed_src_extensions = [".zig"]
        \\allowed_test_extensions = [".zig"]
        \\forbidden_native_extensions = [".c", ".S"]
        \\forbidden_package_path_components = ["AGENTS.md"]
        \\[[approved_dependencies]]
        \\name = "rivulet_stun"
        \\package = "rivulet-stun"
        \\url = "https://example.invalid/rivulet-stun.tar.gz"
        \\hash = "1220abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        \\license = "Apache-2.0 OR MIT"
    ;
    var policy = try parsePolicy(std.testing.allocator, source);
    defer policy.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 1), policy.schema_version);
    try std.testing.expectEqual(@as(usize, 1), policy.approved_packages.len);
    try std.testing.expectEqual(@as(usize, 1), policy.approved_dependencies.len);
}

test "changelog matching is exact to the version heading" {
    const changelog =
        \\# Changelog
        \\## [0.1.0] - 2026-12-08
        \\## 0.1.0-rc.1 - 2026-12-01
    ;
    try std.testing.expect(changelogContainsVersion(changelog, "0.1.0"));
    try std.testing.expect(changelogContainsVersion(changelog, "0.1.0-rc.1"));
    try std.testing.expect(!changelogContainsVersion(changelog, "0.1.1"));
}
