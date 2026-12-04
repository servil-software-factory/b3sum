#!/usr/bin/env python3
"""Shipped-code safety counts and non-rising ratchet for b3sum (SSF QA #4).

    python3 tools/counts.py                   print current counts for working tree
    python3 tools/counts.py --rev REV         print counts at git revision REV
    python3 tools/counts.py --enforce         enforce zero-tolerance & vet ceilings
    python3 tools/counts.py --check BASE [REV]
                                              fail if any ratcheted count exceeds BASE
    python3 tools/counts.py --self-test       prove every check catches a planted fault

Reuses `unsafe_reasons.py` for comment/string/raw-string/test-span masking so
there is a single Rust lexer for all shipped-code checks, and stdlib `tomllib`
for exact `cargo-vet` exemption parsing.
"""

import argparse
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unsafe_reasons as ur

_RUST_WS = r"[ \t\r\n\x0b\x0c]"
_LINT_LEVEL_RE = re.compile(rf"^(?:r#)?(?:allow|expect|warn){_RUST_WS}*[\(\[\{{](.*)[\)\]\}}]$", re.S)
_CFG_ATTR_RE = re.compile(rf"^(?:r#)?cfg_attr{_RUST_WS}*[\(\[\{{](.*)[\)\]\}}]$", re.S)
_TRUNC_LINT_RE = re.compile(rf"\b(?:r#)?clippy{_RUST_WS}*::{_RUST_WS}*(?:r#)?cast_possible_truncation\b")
DEBUG_ASSERT_RE = ur.DEBUG_ASSERT
SILENT_NARROW_RE = re.compile(r"\.\s*to_le_bytes\s*\(\s*\)\s*\[\s*0(?:_?usize)?\s*\]")
CFG_RE = re.compile(r"\bcfg(?:_attr)?!?\s*\(")

# Only `libc 0.2.191` remains exempted in `supply-chain/config.toml`; ratchet
# downward as upstream audits land and never allow new exemptions.
MAX_CEILINGS = {
    "undocumented_unsafe": 0,
    "undocumented_debug_asserts": 0,
    "truncation_allows": 0,
    "silent_narrowings": 0,
    "debug_asserts": 0,
    "vet_exemptions": 1,
}
RATCHETED = tuple(MAX_CEILINGS.keys())


def _split_meta_items(s):
    items, buf, depth = [], [], 0
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _count_meta_truncation_allows(meta):
    m_lint = _LINT_LEVEL_RE.match(meta)
    if m_lint:
        return 1 if _TRUNC_LINT_RE.search(m_lint.group(1)) else 0
    m_cfg = _CFG_ATTR_RE.match(meta)
    if m_cfg:
        parts = _split_meta_items(m_cfg.group(1))
        return sum(_count_meta_truncation_allows(p) for p in parts[1:])
    return 0


def _iter_attributes(body):
    """Yield `(start, end, text)` for every balanced `#?[...]` attribute in
    comment/string-masked Rust source `body`."""
    n = len(body)
    i = 0
    while i < n:
        if body[i] == "#":
            j = i + 1
            if j < n and body[j] == "!":
                j += 1
            while j < n and body[j] in " \t\r\n\x0b\x0c":
                j += 1
            if j < n and body[j] == "[":
                depth = 0
                k = j
                while k < n:
                    if body[k] == "[":
                        depth += 1
                    elif body[k] == "]":
                        depth -= 1
                        if depth == 0:
                            yield (i, k + 1, body[i : k + 1])
                            i = k + 1
                            break
                    k += 1
                else:
                    return
                continue
        i += 1


def count_truncation_allows(body):
    total = 0
    for _start, _end, attr in _iter_attributes(body):
        bracket = attr.find("[")
        if bracket == -1 or not attr.endswith("]"):
            continue
        inner = attr[bracket + 1 : -1].strip()
        total += _count_meta_truncation_allows(inner)
    return total


def count_vet_exemptions(vet_config_text):
    """Parse `supply-chain/config.toml` via stdlib `tomllib`, validate
    exemption table structure, and count total exemption entries (failing
    closed on malformed TOML or invalid entries)."""
    data = tomllib.loads(vet_config_text)
    if "exemptions" not in data:
        return 0
    exemptions = data["exemptions"]
    if not isinstance(exemptions, dict):
        raise ValueError("supply-chain/config.toml: `exemptions` must be a TOML table")
    total = 0
    for crate, entries in exemptions.items():
        if not isinstance(entries, list) or not entries or not all(isinstance(e, dict) for e in entries):
            raise ValueError(f"supply-chain/config.toml: exemptions.{crate} must be a non-empty array of tables")
        total += len(entries)
    return total


def read_tree(rev=None, repo=ROOT):
    files = {}
    if rev is None:
        shipped = ur.shipped_files()
        if not shipped:
            sys.exit("counts: FAIL: no shipped Rust files discovered")
        for rel in shipped:
            with open(os.path.join(repo, rel), encoding="utf-8") as fh:
                files[rel] = fh.read()
        vet_path = os.path.join(repo, "supply-chain", "config.toml")
        if not os.path.isfile(vet_path):
            sys.exit("counts: FAIL: missing supply-chain/config.toml")
        with open(vet_path, encoding="utf-8") as fh:
            vet_cfg = fh.read()
        return files, vet_cfg

    out = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "--name-only", rev], capture_output=True, text=True, check=True).stdout
    names = sorted(out.splitlines())
    for rel in names:
        if ur.is_shipped_path(rel):
            files[rel] = subprocess.run(["git", "-C", repo, "show", f"{rev}:{rel}"], capture_output=True, text=True, check=True).stdout
    if not files:
        sys.exit(f"counts: FAIL: no shipped Rust files found at {rev}")
    if "supply-chain/config.toml" not in names:
        sys.exit(f"counts: FAIL: missing supply-chain/config.toml at {rev}")
    vet_cfg = subprocess.run(["git", "-C", repo, "show", f"{rev}:supply-chain/config.toml"], capture_output=True, text=True, check=True).stdout
    return files, vet_cfg


def measure_files(files, vet_cfg):
    counts = {
        "undocumented_unsafe": 0,
        "undocumented_debug_asserts": 0,
        "truncation_allows": 0,
        "silent_narrowings": 0,
        "debug_asserts": 0,
        "vet_exemptions": count_vet_exemptions(vet_cfg),
        "shipped_code_lines": 0,
        "cfg_conditions": 0,
    }
    for _rel, text in sorted(files.items()):
        counts["undocumented_unsafe"] += len(ur.without_reason(text))
        counts["undocumented_debug_asserts"] += len(ur.debug_assert_without_reason(text))
        body, _ = ur.masked_code(text)
        counts["shipped_code_lines"] += sum(1 for line in body.split("\n") if line.strip())
        counts["truncation_allows"] += count_truncation_allows(body)
        counts["silent_narrowings"] += len(SILENT_NARROW_RE.findall(body))
        counts["debug_asserts"] += len(DEBUG_ASSERT_RE.findall(body))
        counts["cfg_conditions"] += len(CFG_RE.findall(body))
    return counts


def measure(rev=None):
    files, vet_cfg = read_tree(rev)
    return measure_files(files, vet_cfg)


def fmt(counts):
    return ", ".join(f"{k}={v}" for k, v in counts.items())


def check_counts(base_c, rev_c):
    return [f"{k}: {base_c[k]} -> {rev_c[k]}" for k in RATCHETED if rev_c[k] > base_c[k]]


def check_ceilings(counts):
    return [f"{k}={counts[k]} (max {limit})" for k, limit in MAX_CEILINGS.items() if counts[k] > limit]


def _check(cond, msg):
    if not cond:
        sys.exit(f"counts self-test FAIL: {msg}")


def self_test():
    clean_src = (
        "fn ok(x: u32) -> u32 {\n"
        '    let _s = r#"unsafe { debug_assert!(false); #[allow(clippy::cast_possible_truncation)] x.to_le_bytes()[0] }"#;\n'
        "    x\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    fn t() { unsafe {} debug_assert!(true); }\n"
        "}\n"
    )
    clean_vet = '[policy.b3sums]\ncriteria = "agent-safe-to-deploy"\n'
    c0 = measure_files({"src/clean.rs": clean_src}, clean_vet)
    for k in RATCHETED:
        _check(c0[k] == 0, f"clean fixture had nonzero {k}={c0[k]}")

    # Positive resume control: real violation immediately after raw string + #[cfg(test)] mod.
    resume_src = clean_src + "fn shipped_after_test() { unsafe {} }\n"
    cr = measure_files({"src/resume.rs": resume_src}, clean_vet)
    _check(cr["undocumented_unsafe"] == 1, f"failed to resume scanning after masked spans: {cr}")

    planted_cases = [
        ("undocumented_unsafe", {"src/a.rs": "fn f() { unsafe { } }\n"}, clean_vet),
        ("undocumented_debug_asserts", {"src/a.rs": "fn f() { debug_assert!(true); }\n"}, clean_vet),
        ("debug_asserts", {"src/a.rs": "// Debug-only: test\nfn f() { debug_assert_eq!(1, 1); }\n"}, clean_vet),
        ("truncation_allows", {"src/a.rs": "#[allow(clippy :: cast_possible_truncation)]\nfn f(x: u64) -> u32 { x as u32 }\n"}, clean_vet),
        ("truncation_allows", {"src/a.rs": "#[allow{clippy::cast_possible_truncation}]\nfn f(x: u64) -> u32 { x as u32 }\n"}, clean_vet),
        ("truncation_allows", {"src/a.rs": "#[cfg_attr(unix, expect(clippy::cast_possible_truncation))]\nfn f(x: u64) -> u32 { x as u32 }\n"}, clean_vet),
        ("silent_narrowings", {"src/a.rs": "fn f(x: u32) -> u8 { x.to_le_bytes()[0] }\n"}, clean_vet),
        ("silent_narrowings", {"src/a.rs": "fn f(x: u32) -> u8 { x.to_le_bytes()[0usize] }\n"}, clean_vet),
        ("vet_exemptions", {"src/a.rs": "fn f() {}\n"}, '[[exemptions . foo]]\nversion = "1.0.0"\n[[exemptions.bar]]\nversion = "1.0.0"\n'),
    ]
    for metric, files, vet in planted_cases:
        cm = measure_files(files, vet)
        _check(cm[metric] > 0, f"planted {metric} was not detected: {cm}")
        _check(check_ceilings(cm), f"ceiling check failed to reject planted {metric}: {cm}")
        _check(check_counts(c0, cm), f"ratchet check failed to reject planted {metric}: {cm}")

    # Malformed exemption entries must fail closed.
    for bad_vet in ('[exemptions]\nfoo = []\n', '[exemptions]\nfoo = "1.0"\n', '[exemptions]\nfoo = [1]\n'):
        rejected = False
        try:
            count_vet_exemptions(bad_vet)
        except ValueError:
            rejected = True
        _check(rejected, f"malformed exemptions TOML was not rejected: {bad_vet!r}")

    # Revision reader must fail closed when supply-chain/config.toml is absent.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "-C", td, "init", "-q"], check=True, env=env)
        os.makedirs(os.path.join(td, "src"))
        with open(os.path.join(td, "src", "main.rs"), "w", encoding="utf-8") as fh:
            fh.write("fn main() {}\n")
        subprocess.run(["git", "-C", td, "add", "src/main.rs"], check=True, env=env)
        subprocess.run(["git", "-C", td, "commit", "-q", "-m", "no vet config"], check=True, env=env)
        rejected = False
        try:
            read_tree("HEAD", repo=td)
        except SystemExit:
            rejected = True
        _check(rejected, "read_tree accepted revision missing supply-chain/config.toml")

    print(f"counts self-test: PASS ({len(planted_cases)} planted-fault cases + malformed TOML & missing-config revision checks verified)")


def main(argv):
    ap = argparse.ArgumentParser(description="Shipped-code safety counts and ratchet for b3sum", allow_abbrev=False)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--self-test", action="store_true", help="Prove every check catches a planted violation")
    group.add_argument("--enforce", action="store_true", help="Enforce zero-tolerance and vet ceilings on the working tree")
    group.add_argument("--check", nargs="+", metavar="REV", help="Fail if ratcheted counts at [REV] exceed BASE (1 or 2 args: BASE [REV])")
    group.add_argument("--rev", metavar="REV", help="Print counts at git revision REV")
    args = ap.parse_args(argv)

    if args.self_test:
        self_test()
        return
    if args.enforce:
        counts = measure()
        bad = check_ceilings(counts)
        if bad:
            sys.exit("counts: ceiling violation: " + "; ".join(bad))
        print(f"counts: OK ({fmt(counts)})")
        return
    if args.check is not None:
        if len(args.check) > 2:
            ap.error("--check expects BASE [REV] (at most 2 revisions)")
        base = args.check[0]
        rev = args.check[1] if len(args.check) == 2 else None
        base_c = measure(base)
        rev_c = measure(rev)
        rose = check_counts(base_c, rev_c)
        label = rev[:12] if rev else "worktree"
        if rose:
            sys.exit(f"counts: rose above {base} at {label}: " + "; ".join(rose))
        print(f"counts: non-rising vs {base} ({fmt(rev_c)})")
        return
    print(f"counts: {fmt(measure(args.rev))}")


if __name__ == "__main__":
    main(sys.argv[1:])
