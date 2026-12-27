#!/usr/bin/env python3
"""Third-party SIPp interoperability checks for Rivulet Phase 6.

The script launches the native Rivulet CLI on loopback with the same temporary
configuration as the independent Python UAC harness, then runs SIPp 3.x digest
scenarios over UDP and TCP. It never adds SIPp to the Rivulet build or runtime
and never contacts a non-loopback host.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import tempfile

from phase6_sip_interop import (
    DEFAULT_BINARY,
    ROOT,
    reserve_dual_port,
    start_server,
    wait_until_ready,
)


SCENARIO_DIR = ROOT / "scripts" / "interop" / "sipp"
SCENARIOS = (
    "register_auth.xml",
    "message_auth.xml",
    "invite_auth_bye.xml",
)


def fail(message: str) -> None:
    raise RuntimeError(message)


def sipp_version(sipp: str) -> str:
    proc = subprocess.run(
        [sipp, "-v"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=10,
        check=False,
    )
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("SIPp v"):
            return stripped
    return "unknown"


def run_scenario(
    sipp: str,
    port: int,
    scenario_name: str,
    transport: str,
    work_dir: pathlib.Path,
) -> dict[str, object]:
    scenario = SCENARIO_DIR / scenario_name
    log_path = work_dir / f"{scenario.stem}-{transport}.log"
    command = [
        sipp,
        f"127.0.0.1:{port}",
        "-sf",
        str(scenario),
        "-i",
        "127.0.0.1",
        "-m",
        "1",
        "-timeout",
        "5s",
        "-timeout_error",
        "-nostdin",
        "-auth_uri",
        "example.com",
        "-trace_msg",
        "-message_file",
        str(log_path),
    ]
    if transport == "tcp":
        command.extend(["-t", "t1"])
    proc = subprocess.run(
        command,
        cwd=work_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        log_text = log_path.read_text(errors="replace") if log_path.exists() else ""
        fail(
            f"SIPp {scenario_name} over {transport} exited "
            f"{proc.returncode}:\n{proc.stdout[-3000:]}\n{log_text[-3000:]}"
        )
    if not log_path.exists():
        fail(f"SIPp did not write message log for {scenario_name}")
    log = log_path.read_text(errors="replace")
    expected_statuses = ("401", "200")
    if scenario_name == "invite_auth_bye.xml":
        expected_statuses = ("401", "100", "200")
    for status in expected_statuses:
        if f"SIP/2.0 {status} " not in log:
            fail(f"SIPp log for {scenario_name} lacks status {status}")
    if "Authorization: Digest" not in log:
        fail(f"SIPp log for {scenario_name} lacks Digest Authorization")
    if "algorithm=SHA-256" not in log:
        fail(f"SIPp log for {scenario_name} did not use SHA-256")
    if scenario_name == "invite_auth_bye.xml":
        for required in ("CSeq: 1 ACK", "CSeq: 2 ACK", "CSeq: 3 BYE"):
            if required not in log:
                fail(f"SIPp INVITE log lacks {required}")
    return {
        "scenario": scenario_name,
        "transport": transport,
        "exit_code": proc.returncode,
        "sha256_digest": True,
        "statuses": list(expected_statuses),
        "message_log_bytes": len(log.encode("utf-8")),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, default=DEFAULT_BINARY)
    parser.add_argument("--sipp", default=shutil.which("sipp"))
    args = parser.parse_args()
    binary = args.binary.resolve()
    report: dict[str, object] = {
        "ok": False,
        "external_network": False,
        "binary": str(binary),
    }
    if not binary.exists():
        fail(f"Rivulet binary not found: {binary}; run zig build first")
    if not args.sipp:
        fail("SIPp executable not found; install SIPp or pass --sipp")
    sipp = str(args.sipp)
    report["sipp_version"] = sipp_version(sipp)
    report["scenarios"] = []

    port = reserve_dual_port()
    report["bind"] = f"127.0.0.1:{port}"
    process: subprocess.Popen[str] | None = None
    try:
        with tempfile.TemporaryDirectory(
            prefix="rivulet-sipp-interop-"
        ) as tmp:
            temp_dir = pathlib.Path(tmp)
            config_path = temp_dir / "config.json"
            process = start_server(binary, port, config_path)
            wait_until_ready(process, port)
            scenarios = report["scenarios"]
            assert isinstance(scenarios, list)
            for transport in ("udp", "tcp"):
                for scenario in SCENARIOS:
                    scenarios.append(
                        run_scenario(
                            sipp,
                            port,
                            scenario,
                            transport,
                            temp_dir,
                        )
                    )
            report["ok"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5.0)
        if process is not None and process.stdout is not None:
            output = process.stdout.read()
            if not report["ok"] and output:
                report["server_output"] = output[-4000:]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
