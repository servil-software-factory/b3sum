#!/usr/bin/env python3
"""Clean-$HOME real-user CLI smoke test for the installed `b3sum` binary
(Servil Software Factory QA Upgrade #4).

    python3 tools/smoke_user_env.py [PATH_TO_B3SUM]

Executes the compiled `b3sum` binary in an isolated temporary `$HOME` and
minimal environment (no inherited user config) through real end-user workflows:
  1. Regular files: empty, small (1 KiB), and large (1 MiB, both mmap &
     `--no-mmap`), verified bit-for-bit against `tools/blake3_ref.py`.
  2. Standard input (`-`) streaming hash.
  3. Checkfile (`--check`): PASS on valid checkfile, FAIL on single-byte
     tampered file, FAIL on missing file.
  4. Keyed (`--keyed` reading 32-byte key from stdin) and `--derive-key`.
  5. Extended output (`--length 64 --seek 32`) and `--raw` binary output.
  6. Outboard tree (`--outboard`) generation and non-empty `.obao4` check.
  7. `--version` output sanity.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))
import blake3_ref  # noqa: E402


def _clean_env(home_dir):
    return {
        "HOME": str(home_dir),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
    }


def _run(exe, args, cwd, env, stdin_bytes=None, expect_rc=0):
    proc = subprocess.run(
        [str(exe), *args],
        cwd=str(cwd),
        env=env,
        input=stdin_bytes,
        capture_output=True,
        timeout=60,
    )
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"b3sum {' '.join(args)} returned rc={proc.returncode} (expected {expect_rc}):\n"
            f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
        )
    return proc


def main():
    exe = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("target/release/b3sum").resolve()
    if not exe.is_file():
        sys.exit(f"smoke_user_env: binary not found at {exe}")

    with tempfile.TemporaryDirectory(prefix="b3sum-smoke-") as tmp:
        root = Path(tmp)
        home = root / "home"
        work = root / "work"
        home.mkdir()
        work.mkdir()
        env = _clean_env(home)

        # 1. --version
        ver = _run(exe, ["--version"], work, env).stdout.decode("utf-8")
        assert "b3sum" in ver.lower(), f"unexpected --version: {ver!r}"

        # 2. Empty, small (official 1024 B test-vector pattern), and large (1 MiB, exercises mmap) files + --no-mmap.
        data_empty = b""
        data_small = bytes(i % 251 for i in range(1024))
        data_large = bytes((i * 17 + 3) & 0xFF for i in range(1024 * 1024))
        (work / "empty.bin").write_bytes(data_empty)
        (work / "small.bin").write_bytes(data_small)
        (work / "large.bin").write_bytes(data_large)

        exp_empty = blake3_ref.blake3_hex(data_empty)
        exp_small = blake3_ref.blake3_hex(data_small)
        assert exp_small == "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        exp_large = blake3_ref.blake3_hex(data_large)

        out = _run(exe, ["empty.bin", "small.bin", "large.bin"], work, env).stdout.decode("utf-8")
        lines = out.strip().splitlines()
        assert lines == [
            f"{exp_empty}  empty.bin",
            f"{exp_small}  small.bin",
            f"{exp_large}  large.bin",
        ], f"regular hash mismatch:\n{lines}"

        out_nommap = _run(exe, ["--no-mmap", "large.bin"], work, env).stdout.decode("utf-8").strip()
        assert out_nommap == f"{exp_large}  large.bin", f"--no-mmap mismatch: {out_nommap!r}"

        # 3. Standard input streaming hash.
        out_stdin = _run(exe, ["-"], work, env, stdin_bytes=data_small).stdout.decode("utf-8").strip()
        assert out_stdin == f"{exp_small}  -", f"stdin mismatch: {out_stdin!r}"

        # 4. --check: valid pass (rc=0), single-byte tamper fail (rc=1, FAILED), missing file fail (rc=1, FAILED).
        chk_file = work / "sums.b3"
        chk_file.write_text(out, encoding="utf-8")
        _run(exe, ["--check", "sums.b3"], work, env, expect_rc=0)

        tampered = bytearray(data_small)
        tampered[512] ^= 0x01
        (work / "small.bin").write_bytes(tampered)
        p_tamp = _run(exe, ["--check", "sums.b3"], work, env, expect_rc=1)
        assert b"small.bin: FAILED" in p_tamp.stdout, f"unexpected tamper output: {p_tamp.stdout!r}"

        (work / "small.bin").unlink()
        p_miss = _run(exe, ["--check", "sums.b3"], work, env, expect_rc=1)
        assert b"small.bin: FAILED" in p_miss.stdout, f"unexpected missing output: {p_miss.stdout!r}"
        (work / "small.bin").write_bytes(data_small)

        # 5. --keyed (32-byte key on stdin) and --derive-key against official BLAKE3 test vectors.
        key = b"whats the Elvish word for friend"
        assert len(key) == 32
        exp_keyed = "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4"
        out_keyed = _run(exe, ["--keyed", "small.bin"], work, env, stdin_bytes=key).stdout.decode("utf-8").strip()
        assert out_keyed == f"{exp_keyed}  small.bin", f"--keyed mismatch: {out_keyed!r}"

        ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context"
        exp_dk = "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"
        out_dk = _run(exe, ["--derive-key", ctx, "small.bin"], work, env).stdout.decode("utf-8").strip()
        assert out_dk == f"{exp_dk}  small.bin", f"--derive-key mismatch: {out_dk!r}"

        # 6. --length 64 --seek 32 XOF (official vector) and --raw binary output.
        exp_xof = "1cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc5"
        out_xof = _run(exe, ["--length", "64", "--seek", "32", "small.bin"], work, env).stdout.decode("utf-8").strip()
        assert out_xof == f"{exp_xof}  small.bin", f"XOF --seek/--length mismatch: {out_xof!r}"

        raw_out = _run(exe, ["--raw", "small.bin"], work, env).stdout
        assert raw_out == bytes.fromhex(exp_small), f"--raw mismatch: len={len(raw_out)}"

        # 7. --outboard <DIR> writes DIR/<HASH>.obao4 alongside valid root digest.
        ob_dir = work / "outboards"
        ob_dir.mkdir()
        out_ob = _run(exe, ["--outboard", str(ob_dir), "large.bin"], work, env).stdout.decode("utf-8").strip()
        assert out_ob == f"{exp_large}  large.bin", f"--outboard root mismatch: {out_ob!r}"
        obao = ob_dir / f"{exp_large}.obao4"
        assert obao.is_file() and obao.stat().st_size > 0, f"expected non-empty outboard file at {obao}"

    print(f"smoke_user_env: PASS ({exe.name}, 7 end-user workflows in clean $HOME)")


if __name__ == "__main__":
    main()
