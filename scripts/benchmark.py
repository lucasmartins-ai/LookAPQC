#!/usr/bin/env python3
"""Reproduce the numbers published in README.md and docs/benchmarks.md.

Standard library only. Run from the repository root:

    python3 scripts/benchmark.py            # build, measure, print a Markdown report
    python3 scripts/benchmark.py --runs 50  # more scan repetitions per fixture
    python3 scripts/benchmark.py --skip-build --skip-harness

What it measures:
  1. Release binary sizes (`cargo build --release --workspace`, unstripped).
  2. Wall time of `lookapqc scan <fixture> --format agent-json` on every directory
     under fixtures/ (one warm-up run, then --runs timed runs; median, min, max),
     plus a byte-identity check across all runs, the finding count, and the start-up
     time of `lookapqc --version` for comparison.
  3. The same measurement for `lookapqc scan` on this repository (self-scan).
  4. The agent benchmark harness (`cargo test -p lookapqc-mcp --test agent_benchmark
     -- --nocapture`): slice token estimates, codemod happy paths, adversarial catches.

Token counts come from the slicer itself: estimated tokens = bytes / 4, rounded up.
No network access is needed. Respects CARGO_TARGET_DIR.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=REPO, check=True, text=True, capture_output=True, **kwargs)


def target_dir() -> Path:
    env = os.environ.get("CARGO_TARGET_DIR")
    return Path(env) if env else REPO / "target"


def cpu_model() -> str:
    if sys.platform == "darwin":
        try:
            return run(["sysctl", "-n", "machdep.cpu.brand_string"]).stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def environment() -> list[str]:
    commit = run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip()
    # Markdown edits do not change what is measured.
    dirty = run(["git", "status", "--porcelain", "--untracked-files=no", "--", ".", ":!*.md"]).stdout.strip()
    rustc = run(["rustc", "--version"]).stdout.strip()
    return [
        f"- Commit: `{commit}`{' (uncommitted code changes)' if dirty else ''}",
        f"- Toolchain: `{rustc}`",
        f"- Host: {platform.system()} {platform.release()} {platform.machine()}, {cpu_model()}",
    ]


def binary_sizes(bin_dir: Path) -> list[str]:
    rows = ["| Binary | Bytes (unstripped) |", "| :--- | ---: |"]
    for name in ("lookapqc", "lookapqc-mcp"):
        path = bin_dir / name
        rows.append(f"| `{name}` | {path.stat().st_size:,} |")
    return rows


def time_scan(lookapqc: Path, target: Path, runs: int) -> tuple[list[float], bool, dict]:
    """Time `runs` scans after one warm-up; byte identity covers the warm-up too.

    `--fail-on none` keeps a `fail_on` set in a scanned `lookapqc.toml` from turning a
    finished scan into exit code 1.
    """
    cmd = [str(lookapqc), "scan", str(target), "--format", "agent-json", "--fail-on", "none"]
    warm = subprocess.run(cmd, cwd=REPO, check=True, capture_output=True).stdout
    digests, times, out = {hashlib.sha256(warm).hexdigest()}, [], warm
    for _ in range(runs):
        start = time.perf_counter()
        out = subprocess.run(cmd, cwd=REPO, check=True, capture_output=True).stdout
        times.append((time.perf_counter() - start) * 1000)
        digests.add(hashlib.sha256(out).hexdigest())
    return times, len(digests) == 1, json.loads(out)


def scan_timings(lookapqc: Path, runs: int) -> list[str]:
    rows = [
        "| Fixture | Findings | Median ms | Min ms | Max ms | Byte-identical runs |",
        "| :--- | ---: | ---: | ---: | ---: | :---: |",
    ]
    medians = []
    for fixture in sorted(p for p in (REPO / "fixtures").iterdir() if p.is_dir()):
        times, identical, report = time_scan(lookapqc, fixture, runs)
        median = statistics.median(times)
        medians.append(median)
        rows.append(
            f"| `{fixture.name}` | {len(report['findings'])} | {median:.1f} | {min(times):.1f} | "
            f"{max(times):.1f} | {'yes' if identical else 'NO'} |"
        )
    startup = []
    for _ in range(runs + 1):
        start = time.perf_counter()
        subprocess.run([str(lookapqc), "--version"], cwd=REPO, check=True, capture_output=True)
        startup.append((time.perf_counter() - start) * 1000)
    rows.append("")
    rows.append(
        f"{len(medians)} fixtures, {runs} timed runs each after one warm-up; slowest median "
        f"{max(medians):.1f} ms, sum of medians {sum(medians):.1f} ms. "
        f"Wall time includes process start-up: `lookapqc --version` alone has a median of "
        f"{statistics.median(startup[1:]):.1f} ms."
    )
    return rows


def self_scan(lookapqc: Path, runs: int) -> list[str]:
    tracked = len(run(["git", "ls-files"]).stdout.splitlines())
    times, identical, report = time_scan(lookapqc, REPO, runs)
    return [
        f"`lookapqc scan .` on this repository ({tracked} git-tracked files, fixtures included): "
        f"median {statistics.median(times):.1f} ms (min {min(times):.1f}, max {max(times):.1f}) over "
        f"{runs} runs, {len(report['findings'])} findings, {len(report['diagnostics'])} diagnostics, "
        f"byte-identical runs: {'yes' if identical else 'NO'}."
    ]


def agent_harness() -> list[str]:
    proc = run(["cargo", "test", "-p", "lookapqc-mcp", "--test", "agent_benchmark", "--", "--nocapture"])
    # libtest can print `test <name> ... ` before the first metric line when tests run serially.
    lines = [line[line.index("benchmark ") :] for line in proc.stdout.splitlines() if "benchmark " in line]
    if not lines:
        raise SystemExit("agent_benchmark printed no 'benchmark' lines")
    pattern = re.compile(r"benchmark slices (\S+): (\d+) slices, (\d+)/(\d+) estimated tokens \((.+)\)")
    rows = [
        "| Fixture | Slices | Slice tokens | Full-file tokens | Reduction |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    tail = []
    for line in lines:
        match = pattern.match(line)
        if match:
            name, count, sliced, full, pct = match.groups()
            label = "**total**" if name == "total" else f"`{name}`"
            rows.append(f"| {label} | {count} | {int(sliced):,} | {int(full):,} | {pct.replace(' reduction', '')} |")
        else:
            tail.append(f"- `{line}`")
    return rows + [""] + tail


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=20, help="timed scan runs per fixture (default 20)")
    parser.add_argument("--skip-build", action="store_true", help="reuse existing release binaries")
    parser.add_argument("--skip-harness", action="store_true", help="skip the cargo agent_benchmark harness")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be at least 1")

    if not args.skip_build:
        run(["cargo", "build", "--release", "--workspace"])
    bin_dir = target_dir() / "release"
    lookapqc = bin_dir / "lookapqc"
    if not lookapqc.is_file():
        raise SystemExit(f"{lookapqc} not found: build first or drop --skip-build")

    report = ["# LookAPQC benchmark report", "", *environment(), "", "## Release binaries", ""]
    report += binary_sizes(bin_dir)
    report += ["", "## Scan wall time (`lookapqc scan <fixture> --format agent-json`)", ""]
    report += scan_timings(lookapqc, args.runs)
    report += ["", "## Self-scan", ""]
    report += self_scan(lookapqc, args.runs)
    if not args.skip_harness:
        report += ["", "## Agent benchmark harness (`agent_benchmark.rs`)", ""]
        report += agent_harness()
    print("\n".join(report))


if __name__ == "__main__":
    main()
