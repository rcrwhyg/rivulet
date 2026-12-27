# Provenance

This package contains original Rivulet source code extracted and separated
from:

- repository: `rcrwhyg/rivulet`
- source path before extraction:
  - `libs/crypto-transport/src/webrtc_rtp.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtp` packet codec. The development manifest links that package through
the canonical workspace path `../rivulet-rtp`; the release audit rejects the
path until an approved URL plus fixed hash entry exists. Extraction preserves
the project's RFC 6184 subset while separating structural H264 RTP
packetization, depacketization and bounded reordering from Rivulet media and
network adapters.
