#!/usr/bin/env python3
"""Regenerate or drift-check docs/images/b3sum-epyc-1000-files.svg from canonical JSON.

Usage:
    python3 tools/readme_chart.py docs/images/b3sum-epyc-1000-files.json
    python3 tools/readme_chart.py --check docs/images/b3sum-epyc-1000-files.json
    python3 tools/readme_chart.py --self-test
"""

from __future__ import annotations

import argparse
import html
import json
import math
import re
import sys
import tempfile
import tomllib
from pathlib import Path

ROWS = (
    ("b3sums (all cores)", "#7c3aed"),
    ("b3sums (1 thread)", "#a78bfa"),
    ("sha256sum", "#4a6fa5"),
    ("sha1sum", "#7d9bbd"),
    ("md5sum", "#b6c5d6"),
)
REQUIRED_PROVENANCE = ("b3sum_version", "b3sum_commit", "blake3_servil_version", "machine", "methodology", "date")
SEMVER_RE = re.compile(r"(\d+\.\d+\.\d+)")


SOURCE_REPO_URL = "https://github.com/servil-software-factory/b3sum"
REPRO_BENCH_URL = "https://github.com/servil-software-factory/bench-hashes"
DATA_REL_PATH = "docs/images/b3sum-epyc-1000-files.json"


def _xml_comment_safe(text: str) -> str:
    return text.replace("--", "- -")


def render_svg(data: dict) -> str:
    prov = data.get("provenance")
    if not isinstance(prov, dict):
        raise ValueError("chart JSON missing required 'provenance' object")
    for key in REQUIRED_PROVENANCE:
        if not isinstance(prov.get(key), str) or not prov[key].strip():
            raise ValueError(f"chart JSON provenance missing non-empty '{key}'")

    x0, x1, top, rh, gap = 190, 640, 84, 30, 14
    lo, hi = math.log10(0.5), math.log10(100.0)

    def x_pos(v: float) -> float:
        return x0 + (math.log10(v) - lo) / (hi - lo) * (x1 - x0)

    comment_lines = [
        "<!-- ssf-provenance:",
        f"  source: {SOURCE_REPO_URL}",
        f"  data: {SOURCE_REPO_URL}/blob/main/{DATA_REL_PATH}",
        f"  b3sum_version: {_xml_comment_safe(prov['b3sum_version'])}",
        f"  b3sum_commit: {_xml_comment_safe(prov['b3sum_commit'])}",
        f"  blake3_servil_version: {_xml_comment_safe(prov['blake3_servil_version'])}",
        f"  machine: {_xml_comment_safe(prov['machine'])}",
        f"  methodology: {_xml_comment_safe(prov['methodology'])}",
        f"  date: {_xml_comment_safe(prov['date'])}",
        f"  reproduce: {REPRO_BENCH_URL} (bench-hashes b3sum) & python3 tools/readme_chart.py {DATA_REL_PATH}",
        "-->",
    ]
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="352" viewBox="0 0 720 352" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Helvetica, Arial, sans-serif">',
        *comment_lines,
        '<rect width="720" height="352" fill="#ffffff"/>',
        '<text x="190" y="30" font-size="17" font-weight="600" fill="#111827">Hashing a tree of 1000 files (1 MiB each)</text>',
        '<text x="190" y="52" font-size="13" fill="#4b5563">GB/s, log scale, faster &#8594;</text>',
    ]
    y = top
    for label, color in ROWS:
        entry = data.get(label)
        if not isinstance(entry, dict) or not isinstance(entry.get("GBps"), (int, float)) or entry["GBps"] <= 0:
            raise ValueError(f"chart JSON missing positive numeric '{label}.GBps'")
        v = float(entry["GBps"])
        out.append(f'<text x="180" y="{y + 20}" font-size="13" fill="#111827" text-anchor="end" font-weight="600">{label}</text>')
        out.append(f'<rect x="{x0}" y="{y}" width="{x_pos(v) - x0:.1f}" height="{rh}" rx="3" fill="{color}"/>')
        out.append(f'<text x="{x_pos(v) + 8:.1f}" y="{y + 20}" font-size="13" fill="#111827">{v:g} GB/s</text>')
        y += rh + gap
    for tick in (0.5, 1, 2, 5, 10, 20, 50, 100):
        out.append(f'<text x="{x_pos(tick):.1f}" y="{y + 6}" font-size="10" fill="#6b7280" text-anchor="middle">{tick:g}</text>')

    footer_1 = (
        f"b3sum {prov['b3sum_version']} ({prov['b3sum_commit']}, blake3-servil {prov['blake3_servil_version']}), "
        f"{prov['machine']}, {prov['methodology']}, {prov['date']}."
    )
    footer_2 = f"Source & reproduce: github.com/servil-software-factory/b3sum ({DATA_REL_PATH}) · github.com/servil-software-factory/bench-hashes"
    out.append(f'<text x="20" y="318" font-size="10.5" fill="#6b7280">{html.escape(footer_1)}</text>')
    out.append(f'<text x="20" y="335" font-size="10" fill="#6b7280">{html.escape(footer_2)}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def cargo_package_xyz(cargo_toml: Path) -> str:
    doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    pkg = doc.get("package") or {}
    raw = pkg.get("version")
    if not isinstance(raw, str):
        raise ValueError(f"{cargo_toml}: missing [package].version")
    m = SEMVER_RE.search(raw)
    if not m:
        raise ValueError(f"{cargo_toml}: could not parse semver from version={raw!r}")
    return m.group(1)


def cargo_blake3_xyz(cargo_toml: Path) -> str:
    doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    deps = doc.get("dependencies") or {}
    b3 = deps.get("blake3")
    raw = b3.get("version") if isinstance(b3, dict) else b3
    if not isinstance(raw, str):
        raise ValueError(f"{cargo_toml}: missing [dependencies].blake3 version")
    m = SEMVER_RE.search(raw)
    if not m:
        raise ValueError(f"{cargo_toml}: could not parse semver from blake3={raw!r}")
    return m.group(1)


def check_sync(json_path: Path, svg_path: Path, cargo_toml: Path | None = None) -> list[str]:
    problems: list[str] = []
    data = json.loads(json_path.read_text(encoding="utf-8"))
    expected = render_svg(data)
    if not svg_path.is_file():
        problems.append(f"missing SVG: {svg_path}")
    else:
        actual = svg_path.read_text(encoding="utf-8")
        if actual != expected:
            problems.append(f"{svg_path} drifted from {json_path}; run `python3 tools/readme_chart.py {json_path}`")
    if cargo_toml is not None and cargo_toml.is_file():
        want_pkg = cargo_package_xyz(cargo_toml)
        got_pkg = data["provenance"]["b3sum_version"]
        if got_pkg != want_pkg:
            problems.append(f"{json_path} provenance b3sum_version={got_pkg!r} != Cargo.toml {want_pkg!r}")
        want_xyz = cargo_blake3_xyz(cargo_toml)
        got_xyz = data["provenance"]["blake3_servil_version"]
        if got_xyz != want_xyz:
            problems.append(f"{json_path} provenance blake3_servil_version={got_xyz!r} != Cargo.toml {want_xyz!r}")
    return problems


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        sample = {
            "provenance": {
                "b3sum_version": "0.17.0",
                "b3sum_commit": "abc1234",
                "blake3_servil_version": "0.18.0",
                "machine": "AMD EPYC 9255",
                "methodology": "tmpfs warm cache, median of 15 interleaved rounds",
                "date": "2026-12-11",
            },
            "b3sums (all cores)": {"GBps": 70.0, "median_s": 0.015},
            "b3sums (1 thread)": {"GBps": 7.5, "median_s": 0.14},
            "sha256sum": {"GBps": 1.94, "median_s": 0.54},
            "sha1sum": {"GBps": 2.03, "median_s": 0.51},
            "md5sum": {"GBps": 0.71, "median_s": 1.47},
        }
        jp = root / "chart.json"
        sp = root / "chart.svg"
        cp = root / "Cargo.toml"
        jp.write_text(json.dumps(sample, indent=2) + "\n", encoding="utf-8")
        rendered = render_svg(sample)
        assert "<!-- ssf-provenance:" in rendered
        assert "github.com/servil-software-factory/b3sum" in rendered
        assert "github.com/servil-software-factory/bench-hashes" in rendered
        sp.write_text(rendered, encoding="utf-8")
        cp.write_text(
            '[package]\nversion = "0.17.0+dev"\n[dependencies]\nblake3 = { version = "=0.18.0", package = "blake3-servil" }\n',
            encoding="utf-8",
        )
        assert not check_sync(jp, sp, cp)

        # Planted fault 1: SVG drift
        sp.write_text(sp.read_text(encoding="utf-8").replace("70 GB/s", "99 GB/s"), encoding="utf-8")
        assert check_sync(jp, sp, cp)
        sp.write_text(render_svg(sample), encoding="utf-8")

        # Planted fault 2: stale blake3-servil version vs Cargo.toml
        cp.write_text(
            '[package]\nversion = "0.17.0+dev"\n[dependencies]\nblake3 = { version = "=0.19.0", package = "blake3-servil" }\n',
            encoding="utf-8",
        )
        assert check_sync(jp, sp, cp)

        # Planted fault 3: stale b3sum own version vs Cargo.toml
        cp.write_text(
            '[package]\nversion = "0.18.0+dev"\n[dependencies]\nblake3 = { version = "=0.18.0", package = "blake3-servil" }\n',
            encoding="utf-8",
        )
        assert check_sync(jp, sp, cp)

        # Planted fault 4: missing provenance field
        bad = dict(sample)
        bad["provenance"] = {"b3sum_commit": "abc1234"}
        try:
            render_svg(bad)
            raise AssertionError("failed to reject incomplete provenance")
        except ValueError:
            pass

    print("readme_chart.py --self-test: PASS (4/4 planted faults rejected)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate or check b3sum README benchmark SVG from canonical JSON.")
    ap.add_argument("json_path", nargs="?", default="docs/images/b3sum-epyc-1000-files.json")
    ap.add_argument("--svg", default="docs/images/b3sum-epyc-1000-files.svg")
    ap.add_argument("--cargo-toml", default="Cargo.toml")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    jp, sp, cp = Path(args.json_path), Path(args.svg), Path(args.cargo_toml)
    if args.check:
        problems = check_sync(jp, sp, cp)
        if problems:
            for p in problems:
                print(f"FAIL: {p}", file=sys.stderr)
            return 1
        print(f"PASS: {sp} matches {jp} and {cp}")
        return 0

    data = json.loads(jp.read_text(encoding="utf-8"))
    sp.write_text(render_svg(data), encoding="utf-8")
    print(f"wrote {sp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
