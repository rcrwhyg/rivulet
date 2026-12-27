#!/usr/bin/env python3
"""Validate recorded GB28181 RTP/PS media through the native pure-Zig path.

This development-only harness uses a local ffmpeg binary to generate MPEG-1
and MPEG-2 Program Stream fixtures carrying H.264, wraps the bytes in RTP, and
runs the native validator which demuxes PS, reassembles H.264 access units and
publishes frames into a Rivulet media pipeline consumer.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_VALIDATOR = ROOT / "zig-out/bin/rivulet-phase6-gb28181-validate"
STATS_PATTERN = re.compile(
    r"pes=(\d+) frames=(\d+) keyframes=(\d+) bytes=(\d+)"
)


def fail(message: str) -> None:
    raise RuntimeError(message)


def resolve_ffmpeg(value: str | None) -> pathlib.Path:
    candidate = value or shutil.which("ffmpeg")
    if not candidate:
        fail(
            "ffmpeg not found; install it for development validation or pass "
            "--ffmpeg"
        )
    path = pathlib.Path(candidate)
    if not path.is_file():
        fail(f"ffmpeg binary not found: {path}")
    return path


def resolve_validator(value: str | None) -> pathlib.Path:
    path = pathlib.Path(value) if value else DEFAULT_VALIDATOR
    if not path.is_file():
        fail(
            f"validator binary not found: {path}; run `zig build` before this "
            "interop check"
        )
    return path


def generate_fixture(
    ffmpeg: pathlib.Path,
    output: pathlib.Path,
    muxer: str,
) -> None:
    command = [
        str(ffmpeg),
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        "lavfi",
        "-i",
        "testsrc=size=160x96:rate=5",
        "-frames:v",
        "5",
        "-c:v",
        "libx264",
        "-preset",
        "ultrafast",
        "-g",
        "5",
        "-bf",
        "0",
        "-pix_fmt",
        "yuv420p",
        "-f",
        muxer,
        str(output),
    ]
    completed = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        fail(
            f"ffmpeg {muxer} fixture generation failed: "
            f"{completed.stderr.strip()}"
        )
    if output.stat().st_size == 0:
        fail(f"ffmpeg produced an empty {muxer} fixture")


def first_video_stream_id(path: pathlib.Path) -> int:
    data = path.read_bytes()
    cursor = 0
    while cursor + 4 <= len(data):
        if data[cursor : cursor + 3] != b"\x00\x00\x01":
            cursor += 1
            continue
        stream_id = data[cursor + 3]
        if stream_id == 0xBA:
            if cursor + 14 > len(data):
                break
            first = data[cursor + 4]
            if first & 0xC0 == 0x40:
                cursor += 14 + (data[cursor + 13] & 0x07)
            elif first & 0xF0 == 0x20:
                cursor += 12
            else:
                fail(f"invalid MPEG-PS pack header at offset {cursor}")
        elif stream_id in (0xBB, 0xBC, 0xBE, 0xBF):
            if cursor + 6 > len(data):
                break
            length = int.from_bytes(
                data[cursor + 4 : cursor + 6],
                "big",
            )
            cursor += 6 + length
        elif stream_id == 0xB9:
            cursor += 4
        elif 0xE0 <= stream_id <= 0xEF:
            return stream_id
        else:
            cursor += 1
    fail(f"no MPEG-PS video PES stream found in {path}")
    raise AssertionError


def validate_fixture(
    validator: pathlib.Path,
    path: pathlib.Path,
    muxer: str,
) -> dict[str, object]:
    stream_id = first_video_stream_id(path)
    completed = subprocess.run(
        [str(validator), str(path), hex(stream_id)],
        check=False,
        capture_output=True,
        text=True,
    )
    output = (completed.stdout + completed.stderr).strip()
    if completed.returncode != 0:
        fail(
            f"validator failed for {muxer} (exit {completed.returncode}): "
            f"{output}"
        )
    match = STATS_PATTERN.search(output)
    if not match:
        fail(f"validator output lacked statistics for {muxer}: {output}")
    pes, frames, keyframes, byte_count = (int(value) for value in match.groups())
    if pes == 0 or frames < 5 or keyframes == 0 or byte_count == 0:
        fail(
            f"unexpected {muxer} validation statistics: "
            f"pes={pes} frames={frames} keyframes={keyframes} bytes={byte_count}"
        )
    return {
        "muxer": muxer,
        "stream_id": hex(stream_id),
        "pes": pes,
        "frames": frames,
        "keyframes": keyframes,
        "bytes": byte_count,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ffmpeg", help="development ffmpeg binary")
    parser.add_argument("--validator", help="native validator binary")
    args = parser.parse_args()

    ffmpeg = resolve_ffmpeg(args.ffmpeg)
    validator = resolve_validator(args.validator)

    results: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(
        prefix="rivulet-gb28181-media-",
    ) as directory:
        temporary = pathlib.Path(directory)
        for muxer in ("mpeg", "vob"):
            fixture = temporary / f"gb28181-{muxer}.mpg"
            generate_fixture(ffmpeg, fixture, muxer)
            results.append(validate_fixture(validator, fixture, muxer))

    print(
        json.dumps(
            {
                "ok": True,
                "external_network": False,
                "tools": {
                    "ffmpeg": str(ffmpeg),
                    "validator": str(validator),
                },
                "fixtures": results,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
