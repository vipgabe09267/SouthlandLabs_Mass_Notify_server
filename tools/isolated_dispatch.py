#!/usr/bin/python3
"""Run each registered suite in a fresh PBX-isolated namespace."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
STABILITY = [
    "tools/test_desktop_app_compat.py",
    "tools/test_desktop_fleet_load.py",
    "tools/test_desktop_streaming.py",
    "tools/test_desktop_paging_http.py",
    "tools/test_panic_phone.php",
    "tools/test_live_paging_asterisk.py",
    "tools/test_phone_capacity_asterisk.py",
    "tools/test_phone_collector_service.php",
    "tools/test_phone_outcomes.py",
    "tools/test_incident_integration.php",
    "tools/test_scheduled_delivery_jobs.php",
    "tools/test_lightning_observations.py",
    "tools/test_weather_queue.py",
    "tools/test_generated_media_retention.py",
    "tools/test_operational_backup.py",
    "tools/test_incident_replay_restore.php",
]

# Recognize the fixture conventions and unittest summaries. A message about
# testing a skipped delivery is not a reason to mark a suite partial.
SKIP = re.compile(
    rb"^(?:SKIP(?:PED)?[: ]|Desktop cross-repository qualification not run:"
    rb"|OK \([^\n)]*\bskipped=[1-9]\d*\b)", re.M
)


def outcome(code: int, output: bytes) -> str:
    if code:
        return "FAIL"
    return "PARTIAL" if SKIP.search(output) else "PASS"


def exit_status(failures: list[str], partials: list[str], strict: bool) -> int:
    return int(bool(failures or (strict and partials)))


def another_round(completed: int, repeat: int, deadline: float | None, now: float) -> bool:
    return completed < repeat if deadline is None else now < deadline


def suites(root: Path, selected: list[str], seed: int | None) -> list[Path]:
    names = selected or re.findall(
        r'^(?:python3|php|bash|node) "\$\{ROOT_DIR\}/tools/(test_[^"/]+)"$',
        (root / "tools/build_tgz.sh").read_text(),
        re.M,
    )
    paths = []
    for name in names:
        path = Path(name) if selected else Path("tools") / name
        if (
            path.parent != Path("tools")
            or not re.fullmatch(r"test_[A-Za-z0-9_]+\.(?:py|php|sh|js)", path.name)
            or not (root / path).is_file()
            or (root / path).is_symlink()
        ):
            raise ValueError("Unknown fixture path: " + str(path))
        if path in paths:
            raise ValueError("Duplicate fixture path: " + str(path))
        paths.append(path)
    if not paths:
        raise ValueError("No fixture suites were discovered.")
    if seed is not None:
        random.Random(seed).shuffle(paths)
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shuffle-seed", type=int)
    length = parser.add_mutually_exclusive_group()
    length.add_argument("--repeat", type=int, choices=(1, 2, 3), default=1)
    length.add_argument("--hours", type=int, metavar="1..72",
                        help="Run complete stability rounds for this many hours in a disposable lab.")
    parser.add_argument("--stability", action="store_true",
                        help="Repeat the isolated delivery and recovery checks with no skips allowed.")
    parser.add_argument("--require-complete", action="store_true",
                        help="Fail if a selected suite reports a skipped test.")
    parser.add_argument("tests", nargs="*")
    args = parser.parse_args()
    if args.hours is not None and (not args.stability or not 1 <= args.hours <= 72):
        parser.error("--hours requires --stability and a duration from 1 to 72 hours.")
    if args.stability and args.tests:
        parser.error("Use either the stability profile or individual fixture names.")
    tests = suites(ROOT, STABILITY if args.stability else args.tests, args.shuffle_seed)
    failures = []
    partials = []
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("SLS_TEST_PARENT_") and key != "SLS_TEST_NAMESPACE"
    }
    if args.stability:
        environment["SLS_DESKTOP_APP_REQUIRED"] = "1"
        args.require_complete = True
    deadline = time.monotonic() + args.hours * 3600 if args.hours else None
    iteration = total = 0
    while another_round(iteration, args.repeat, deadline, time.monotonic()):
        for path in tests:
            print(
                "\nFRESH BASELINE " + str(path) + f" (pass {iteration + 1})", flush=True
            )
            started = time.monotonic()
            try:
                result = subprocess.run(
                    [
                        "bash",
                        str(ROOT / "tools/run_isolated_tests.sh"),
                        "--single",
                        str(path),
                    ],
                    cwd=ROOT,
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=300,
                    check=False,
                )
                output = result.stdout
                state = outcome(result.returncode, output)
            except subprocess.TimeoutExpired as error:
                output = (error.stdout or b"") + b"\n300-second namespace limit exceeded.\n"
                state = "TIMEOUT"
            sys.stdout.buffer.write(output)
            if state == "PARTIAL":
                partials.append(str(path))
            elif state != "PASS":
                failures.append(str(path))
            elapsed = time.monotonic() - started
            print(f"\nRESULT {state} {path} pass={iteration+1} seconds={elapsed:.3f}", flush=True)
            total += 1
            if args.stability and state != "PASS":
                break
        iteration += 1
        if args.stability and (partials or failures):
            break
    print(
        f"\n{total-len(failures)-len(partials)}/{total} independent fixture suites passed"
        f" without reported skips. Partial {len(partials)}. Failed {len(failures)}.",
        flush=True,
    )
    if partials:
        print("Partial: " + ", ".join(partials), flush=True)
    if failures:
        print("Failed: " + ", ".join(failures), flush=True)
    return exit_status(failures, partials, args.require_complete)


if __name__ == "__main__":
    raise SystemExit(main())
