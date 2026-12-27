# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtmp/errors.zig`
  - `libs/protocols/src/rtmp/handshake.zig`
  - `libs/protocols/src/rtmp/chunk.zig`
  - `libs/protocols/src/rtmp/amf0.zig`
  - `libs/protocols/src/rtmp/command.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses only the Zig standard library. Extraction
preserves RTMP wire, chunking, AMF0 and command behavior while leaving the
media-producer demux bridge in `libs/protocols`.
