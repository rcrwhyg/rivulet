pub const Span = struct {
    start: usize,
    end: usize,

    pub fn len(self: Span) usize {
        return self.end - self.start;
    }

    pub fn isEmpty(self: Span) bool {
        return self.start == self.end;
    }

    pub fn emptyAt(offset: usize) Span {
        return .{ .start = offset, .end = offset };
    }
};
