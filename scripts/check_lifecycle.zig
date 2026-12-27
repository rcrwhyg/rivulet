const std = @import("std");

const Allocator = std.mem.Allocator;
const Io = std.Io;

const max_file_bytes = 4 * 1024 * 1024;

const RawPhase = struct {
    id: []const u8,
    title: []const u8,
    status: []const u8,
    owner: []const u8,
    schedule: []const u8,
    target_gate: []const u8,
    summary: []const u8,
    exit_criteria: []const []const u8,
    evidence: []const []const u8 = &.{},
    review_trigger: ?[]const u8 = null,
};

const RawItem = struct {
    id: []const u8,
    title: []const u8,
    kind: []const u8,
    phase: []const u8,
    status: []const u8,
    owner: []const u8,
    decision_ref: []const u8,
    schedule: []const u8,
    target_gate: []const u8,
    summary: []const u8,
    dependencies: []const []const u8 = &.{},
    exit_criteria: []const []const u8,
    evidence: []const []const u8 = &.{},
    review_trigger: ?[]const u8 = null,
    package_name: ?[]const u8 = null,
};

const Registry = struct {
    schema_version: u32,
    updated_at: []const u8,
    phases: []const RawPhase,
    items: []const RawItem,
};

const ValidationError = error{
    InvalidSchema,
    InvalidPhaseSet,
    InvalidId,
    DuplicateId,
    InvalidKind,
    InvalidPhase,
    InvalidStatus,
    InvalidSchedule,
    MissingField,
    MissingEvidence,
    MissingReviewTrigger,
    InvalidPackageName,
    PackageCoverageMismatch,
    PackageDirectoryMismatch,
    UnknownDependency,
    SelfDependency,
    DependencyCycle,
    MissingAnchor,
};

const required_anchor_ids = [_][]const u8{
    "P5-CLOSEOUT-SCOPE-20261208",
    "P5-SRT-TSBPD-NEGOTIATION",
    "P5-SRT-AES-GCM-KM-REFRESH",
    "P5-DOD-FFMPEG-SRT",
    "P5-WEBRTC-WHIP-WHEP-HTTP",
    "P5-WEBRTC-TRICKLE-ICE-ETAG",
    "P5-WEBRTC-PARTIAL-MLINE",
    "P5-WEBRTC-ICE-RESTART",
    "P5-WEBRTC-CODEC-EXPANSION",
    "P5-WEBRTC-DATACHANNEL-APP-ROUTING",
    "P5-TURN-CLIENT-TCP",
    "P5-TURN-TLS-DTLS",
    "P5-DOD-CHROME-WEBRTC",
    "P5-DOD-WIRESHARK-DTLS-SRTP",
    "P5-DOD-NACK-TWCC",
    "P5-DOD-MALFORMED-FUZZ",
    "P5-FUZZ-COVERAGE-GUIDED",
    "P5-SOAK",
    "CROSS-TLS-SERVER-TRANSPORT",
    "P6-SIP-TRANSPORT-REGISTRAR",
    "P6-GB28181-SIGNALING",
    "P6-GB28181-MEDIA",
    "P6-ONVIF",
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const registry_text = try readFile(allocator, io, "docs/governance/lifecycle.json");
    defer allocator.free(registry_text);
    var parsed = std.json.parseFromSlice(Registry, allocator, registry_text, .{}) catch |err| {
        std.debug.print("lifecycle registry JSON parse failed: {t}\n", .{err});
        return err;
    };
    defer parsed.deinit();

    const policy_text = try readFile(allocator, io, "policy/deny.toml");
    defer allocator.free(policy_text);
    const approved = try parseApprovedPackages(allocator, policy_text);
    defer freeStrings(allocator, approved);

    const package_dirs = try discoverPackageDirs(allocator, io);
    defer freeStrings(allocator, package_dirs);

    validateRegistry(&parsed.value, approved, package_dirs, true) catch |err| {
        std.debug.print("lifecycle registry invalid: {t}\n", .{err});
        return err;
    };
    std.debug.print("lifecycle registry check passed ({d} phases, {d} items, {d} packages).\n", .{
        parsed.value.phases.len,
        parsed.value.items.len,
        approved.len,
    });
}

fn readFile(allocator: Allocator, io: Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_file_bytes),
    );
}

fn parseApprovedPackages(
    allocator: Allocator,
    policy_text: []const u8,
) ![]const []const u8 {
    const key = "approved_packages";
    const key_start = std.mem.indexOf(u8, policy_text, key) orelse
        return error.MissingApprovedPackages;
    const equals = std.mem.indexOfScalarPos(u8, policy_text, key_start, '=') orelse
        return error.InvalidApprovedPackages;
    const open = std.mem.indexOfScalarPos(u8, policy_text, equals, '[') orelse
        return error.InvalidApprovedPackages;

    var result: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (result.items) |name| allocator.free(name);
        result.deinit(allocator);
    }
    var cursor = open + 1;
    while (cursor < policy_text.len) {
        const character = policy_text[cursor];
        if (character == ']') break;
        if (character == '"') {
            const start = cursor + 1;
            const end_rel = std.mem.indexOfScalar(
                u8,
                policy_text[start..],
                '"',
            ) orelse return error.InvalidApprovedPackages;
            const end = start + end_rel;
            try result.append(allocator, try allocator.dupe(
                u8,
                policy_text[start..end],
            ));
            cursor = end + 1;
            continue;
        }
        cursor += 1;
    }
    if (cursor >= policy_text.len or policy_text[cursor] != ']') {
        return error.InvalidApprovedPackages;
    }
    return result.toOwnedSlice(allocator);
}

fn discoverPackageDirs(
    allocator: Allocator,
    io: Io,
) ![]const []const u8 {
    var result: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (result.items) |name| allocator.free(name);
        result.deinit(allocator);
    }
    const dir = std.Io.Dir.cwd().openDir(
        io,
        "packages",
        .{ .iterate = true, .follow_symlinks = false },
    ) catch |err| switch (err) {
        error.FileNotFound => return result.toOwnedSlice(allocator),
        else => return err,
    };
    defer dir.close(io);
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        if (!std.mem.startsWith(u8, entry.name, "rivulet-")) continue;
        try result.append(allocator, try allocator.dupe(u8, entry.name));
    }
    return result.toOwnedSlice(allocator);
}

fn freeStrings(allocator: Allocator, strings: []const []const u8) void {
    for (strings) |value| allocator.free(value);
    if (strings.len != 0) allocator.free(strings);
}

fn validateRegistry(
    registry: *const Registry,
    approved: []const []const u8,
    package_dirs: []const []const u8,
    require_anchors: bool,
) !void {
    if (registry.schema_version != 1 or registry.updated_at.len == 0) {
        return error.InvalidSchema;
    }
    try validatePhases(registry.phases);
    if (registry.items.len == 0) return error.MissingField;

    // Validation is allocation-free for callers that use this function in
    // self-tests; duplicate/dependency checks use bounded linear scans.
    for (registry.items, 0..) |item, index| {
        try validateItemBasics(&item);
        for (registry.items[0..index]) |previous| {
            if (std.mem.eql(u8, previous.id, item.id)) return error.DuplicateId;
        }
    }
    try validatePackageCoverage(registry.items, approved, package_dirs);
    try validateDependencies(registry.items);
    if (require_anchors) try validateAnchors(registry.items);
}

fn validatePhases(phases: []const RawPhase) !void {
    if (phases.len != 8) return error.InvalidPhaseSet;
    for (phases, 0..) |phase, index| {
        var expected_buffer: [32]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buffer, "phase-{d}", .{index});
        if (!std.mem.eql(u8, phase.id, expected)) return error.InvalidPhaseSet;
        try requireNonEmpty(phase.title);
        try requireNonEmpty(phase.owner);
        try requireNonEmpty(phase.summary);
        try requireNonEmpty(phase.target_gate);
        try validateStatus(phase.status);
        try validateSchedule(phase.schedule);
        try validateCriteria(phase.exit_criteria);
        try validateEvidence(phase.status, phase.evidence);
        try validateTrigger(phase.status, phase.review_trigger);
    }
}

fn validateItemBasics(item: *const RawItem) !void {
    try requireNonEmpty(item.id);
    try requireNonEmpty(item.title);
    try requireNonEmpty(item.owner);
    try requireNonEmpty(item.decision_ref);
    try requireNonEmpty(item.target_gate);
    try requireNonEmpty(item.summary);
    try validateKind(item.kind);
    try validatePhaseReference(item.phase);
    try validateStatus(item.status);
    try validateSchedule(item.schedule);
    try validateCriteria(item.exit_criteria);
    try validateEvidence(item.status, item.evidence);
    try validateTrigger(item.status, item.review_trigger);
    if (std.mem.eql(u8, item.kind, "package")) {
        const package_name = item.package_name orelse return error.MissingField;
        if (!std.mem.startsWith(u8, package_name, "rivulet-")) {
            return error.InvalidPackageName;
        }
    } else if (item.package_name != null) {
        return error.InvalidPackageName;
    }
}

fn validatePackageCoverage(
    items: []const RawItem,
    approved: []const []const u8,
    package_dirs: []const []const u8,
) !void {
    for (approved) |approved_name| {
        var matches: usize = 0;
        for (items) |item| {
            if (std.mem.eql(u8, item.kind, "package") and
                item.package_name != null and
                std.mem.eql(u8, item.package_name.?, approved_name))
            {
                matches += 1;
            }
        }
        if (matches != 1) return error.PackageCoverageMismatch;
    }
    for (items) |item| {
        if (!std.mem.eql(u8, item.kind, "package")) continue;
        const package_name = item.package_name orelse return error.MissingField;
        if (!isListed(approved, package_name)) return error.InvalidPackageName;
        const has_dir = isListed(package_dirs, package_name);
        const status = item.status;
        if (has_dir) {
            if (std.mem.eql(u8, status, "proposed") or
                std.mem.eql(u8, status, "deferred") or
                std.mem.eql(u8, status, "rejected") or
                std.mem.eql(u8, status, "blocked"))
            {
                return error.PackageDirectoryMismatch;
            }
        } else if (std.mem.eql(u8, status, "in_progress") or
            std.mem.eql(u8, status, "implemented") or
            std.mem.eql(u8, status, "verified") or
            std.mem.eql(u8, status, "closed"))
        {
            return error.PackageDirectoryMismatch;
        }
    }
    for (package_dirs) |dir_name| {
        if (!isListed(approved, dir_name)) return error.PackageDirectoryMismatch;
    }
}

fn validateDependencies(items: []const RawItem) !void {
    for (items) |item| {
        for (item.dependencies) |dependency| {
            if (std.mem.eql(u8, dependency, item.id)) return error.SelfDependency;
            if (!hasItem(items, dependency)) return error.UnknownDependency;
        }
    }
    for (items, 0..) |_, start_index| {
        if (try dependencyCycle(items, start_index, start_index, 0)) {
            return error.DependencyCycle;
        }
    }
}

fn dependencyCycle(
    items: []const RawItem,
    target_index: usize,
    current_index: usize,
    depth: usize,
) !bool {
    if (depth > items.len) return true;
    const current = items[current_index];
    for (current.dependencies) |dependency| {
        if (std.mem.eql(u8, dependency, items[target_index].id)) return true;
        const next = findItemIndex(items, dependency) orelse continue;
        if (try dependencyCycle(items, target_index, next, depth + 1)) {
            return true;
        }
    }
    return false;
}

fn validateAnchors(items: []const RawItem) !void {
    for (required_anchor_ids) |anchor| {
        if (!hasItem(items, anchor)) return error.MissingAnchor;
    }
}

fn findItemIndex(items: []const RawItem, wanted: []const u8) ?usize {
    for (items, 0..) |item, index| {
        if (std.mem.eql(u8, item.id, wanted)) return index;
    }
    return null;
}

fn hasItem(items: []const RawItem, wanted: []const u8) bool {
    return findItemIndex(items, wanted) != null;
}

fn isListed(values: []const []const u8, wanted: []const u8) bool {
    for (values) |value| {
        if (std.mem.eql(u8, value, wanted)) return true;
    }
    return false;
}

fn validateKind(kind: []const u8) !void {
    const allowed = [_][]const u8{
        "package",
        "capability",
        "verification",
        "decision",
        "release",
        "risk",
    };
    if (!isListed(&allowed, kind)) return error.InvalidKind;
}

fn validatePhaseReference(phase: []const u8) !void {
    if (std.mem.eql(u8, phase, "cross-phase")) return;
    const valid = [_][]const u8{
        "phase-0", "phase-1", "phase-2", "phase-3",
        "phase-4", "phase-5", "phase-6", "phase-7",
    };
    if (!isListed(&valid, phase)) return error.InvalidPhase;
}

fn validateStatus(status: []const u8) !void {
    const allowed = [_][]const u8{
        "proposed",
        "accepted",
        "scheduled",
        "in_progress",
        "implemented",
        "verified",
        "closed",
        "deferred",
        "blocked",
        "rejected",
    };
    if (!isListed(&allowed, status)) return error.InvalidStatus;
}

fn validateSchedule(schedule: []const u8) !void {
    const allowed = [_][]const u8{
        "current",
        "phase-5-closeout",
        "phase-6",
        "phase-7",
        "trigger-only",
        "maintenance",
    };
    if (!isListed(&allowed, schedule)) return error.InvalidSchedule;
}

fn validateCriteria(criteria: []const []const u8) !void {
    if (criteria.len == 0) return error.MissingField;
    for (criteria) |criterion| try requireNonEmpty(criterion);
}

fn validateEvidence(status: []const u8, evidence: []const []const u8) !void {
    if (std.mem.eql(u8, status, "implemented") or
        std.mem.eql(u8, status, "verified") or
        std.mem.eql(u8, status, "closed"))
    {
        if (evidence.len == 0) return error.MissingEvidence;
        for (evidence) |entry| try requireNonEmpty(entry);
    }
}

fn validateTrigger(status: []const u8, trigger: ?[]const u8) !void {
    if (std.mem.eql(u8, status, "deferred") or
        std.mem.eql(u8, status, "blocked"))
    {
        const text = trigger orelse return error.MissingReviewTrigger;
        if (text.len == 0) return error.MissingReviewTrigger;
    }
}

fn requireNonEmpty(value: []const u8) !void {
    if (value.len == 0) return error.MissingField;
}

fn testPhases() [8]RawPhase {
    const ids = [_][]const u8{
        "phase-0", "phase-1", "phase-2", "phase-3",
        "phase-4", "phase-5", "phase-6", "phase-7",
    };
    var phases: [8]RawPhase = undefined;
    for (0..8) |index| {
        phases[index] = .{
            .id = ids[index],
            .title = "test phase",
            .status = "scheduled",
            .owner = "test",
            .schedule = "maintenance",
            .target_gate = "test gate",
            .summary = "test phase",
            .exit_criteria = &.{"exit"},
        };
    }
    return phases;
}

fn testPackageItem() RawItem {
    return .{
        .id = "PKG-RIVULET-TEST",
        .title = "test package",
        .kind = "package",
        .phase = "phase-5",
        .status = "scheduled",
        .owner = "test",
        .decision_ref = "test",
        .schedule = "phase-7",
        .target_gate = "test gate",
        .summary = "test",
        .dependencies = &.{},
        .exit_criteria = &.{"tests pass"},
        .evidence = &.{},
        .review_trigger = null,
        .package_name = "rivulet-test",
    };
}

fn testRegistry(items: []const RawItem, phases: []const RawPhase) Registry {
    return .{
        .schema_version = 1,
        .updated_at = "2026-12-08",
        .phases = phases,
        .items = items,
    };
}

test "lifecycle registry accepts a valid minimal registry" {
    const phases = testPhases();
    const items = [_]RawItem{testPackageItem()};
    const registry = testRegistry(&items, &phases);
    const approved = [_][]const u8{"rivulet-test"};
    try validateRegistry(&registry, &approved, &.{}, false);
}

test "lifecycle registry rejects missing package coverage" {
    const phases = testPhases();
    const items = [_]RawItem{testPackageItem()};
    const registry = testRegistry(&items, &phases);
    const approved = [_][]const u8{ "rivulet-test", "rivulet-missing" };
    try std.testing.expectError(
        error.PackageCoverageMismatch,
        validateRegistry(&registry, &approved, &.{}, false),
    );
}

test "lifecycle registry rejects deferred items without a trigger" {
    const phases = testPhases();
    var item = testPackageItem();
    item.status = "deferred";
    const items = [_]RawItem{item};
    const registry = testRegistry(&items, &phases);
    const approved = [_][]const u8{"rivulet-test"};
    try std.testing.expectError(
        error.MissingReviewTrigger,
        validateRegistry(&registry, &approved, &.{}, false),
    );
}

test "lifecycle registry requires evidence for verified items" {
    const phases = testPhases();
    var item = testPackageItem();
    item.status = "verified";
    const items = [_]RawItem{item};
    const registry = testRegistry(&items, &phases);
    const approved = [_][]const u8{"rivulet-test"};
    try std.testing.expectError(
        error.MissingEvidence,
        validateRegistry(&registry, &approved, &.{"rivulet-test"}, false),
    );
}

test "lifecycle registry rejects duplicate IDs and dependency cycles" {
    const phases = testPhases();
    const duplicate_items = [_]RawItem{ testPackageItem(), testPackageItem() };
    const duplicate_registry = testRegistry(&duplicate_items, &phases);
    const approved = [_][]const u8{"rivulet-test"};
    try std.testing.expectError(
        error.DuplicateId,
        validateRegistry(&duplicate_registry, &approved, &.{}, false),
    );

    var first = testPackageItem();
    first.kind = "capability";
    first.id = "A";
    first.package_name = null;
    var second = first;
    second.id = "B";
    const first_deps = [_][]const u8{"B"};
    const second_deps = [_][]const u8{"A"};
    first.dependencies = &first_deps;
    second.dependencies = &second_deps;
    const cycle_items = [_]RawItem{
        testPackageItem(),
        first,
        second,
    };
    const cycle_registry = testRegistry(&cycle_items, &phases);
    try std.testing.expectError(
        error.DependencyCycle,
        validateRegistry(&cycle_registry, &approved, &.{}, false),
    );
}

test "lifecycle registry enforces required Phase 5 and Phase 6 anchors" {
    const phases = testPhases();
    const items = [_]RawItem{testPackageItem()};
    const registry = testRegistry(&items, &phases);
    const approved = [_][]const u8{"rivulet-test"};
    try std.testing.expectError(
        error.MissingAnchor,
        validateRegistry(&registry, &approved, &.{}, true),
    );
}
