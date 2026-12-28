# OBS HTTP-FLV manual checklist

OBS cannot use this checklist until the runner exposes a media listener. Keep this
checklist for integrating HTTP-FLV delivery with the CLI runner:

1. Build and start the runner with a control configuration.
2. Add a media listener that wraps the HTTP-FLV delivery core.
3. Use the Control API to create a logical stream.
4. In OBS, play the rendered HTTP-FLV endpoint with a custom browser source or
   external VLC command.
5. Verify keyframe-aligned startup, continuous timestamps, and clean disconnect.

Do not run this checklist in CI; OBS is an external desktop application.
