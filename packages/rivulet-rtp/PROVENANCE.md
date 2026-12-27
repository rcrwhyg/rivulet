# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source path before extraction: `libs/protocols/src/rtsp/rtp.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library.

The `csrc` storage was changed from a borrowed parser-local slice to an inline
array during package extraction to remove a dangling-slice lifetime hazard.
