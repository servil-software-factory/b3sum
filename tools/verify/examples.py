"""Run the actual host b3sum against the proved Lean byte specification.

This is differential testing, not a premise or a theorem about a binary.
On a cross-target extraction the recorded CLI target is still the host.
"""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import tempfile

from run import file_sha256

SIZES = ((0, 0), (0, 32), (1, 1), (63, 31), (64, 32), (65, 17), (1023, 32), (1024, 23), (1025, 32), (2049, 32))
# Official unkeyed empty-input digest, independent of the two computations.
EMPTY = bytes.fromhex('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262')
MODES = ((), ('--keyed',), ('--derive-key', 'b3sum output example'))
FORMATS = (('--raw',), ('--no-names',), (), ('--tag',))


def matrix(text: str):
    """Fixed coverage, including order, not a count of lines alone."""
    cases = product(SIZES, range(len(MODES)), range(len(FORMATS)))
    for line, ((size, length), mode, fmt) in zip(text.splitlines(), cases, strict=True):
        row = json.loads(line)
        assert row[:4] == [size, length, mode, fmt] and len(row) == 5, 'wrong example'
        assert isinstance(row[4], list) and all(type(b) is int and 0 <= b <= 255 for b in row[4])
        data = bytes(row[4])
        if (size, length, mode, fmt) == (0, 32, 0, 0):
            assert data == EMPTY, 'empty digest mismatch'
        yield size, length, mode, fmt, data


def compare(binary: Path, text: str, work: Path, env: dict) -> int:
    count = 0
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for n, length, mode, fmt, expected in matrix(text):
            name = 'line\nbreak\\file' if n % 2 else 'sample'
            (Path(tmp) / name).write_bytes(bytes(i % 251 for i in range(n)))
            args = [binary, '--num-threads', '1', *MODES[mode], *FORMATS[fmt], '--length', str(length), name]
            # Public example key bytes, not user input.
            key = bytes(range(32)) if mode == 1 else b''
            p = subprocess.run(args, cwd=tmp, env=dict(env, HOME=tmp), input=key, capture_output=True, timeout=15)
            assert p.returncode == 0 and not p.stderr, (args[1:], p.returncode, p.stderr[:512])
            assert p.stdout == expected, (n, length, mode, fmt, p.stdout, expected)
            count += 1
    return count


def verify(run, host: str, target: str, prof: str, root: Path, w: Path, leanbin: Path, env: dict) -> dict:
    script = root / 'tools/verify/fixtures/Compare.lean'
    rows = run([leanbin / 'lean', '-DwarningAsError=true', '--run', script], cwd=w,
               env=env, out=w / 'examples.log', timeout=120)
    # A separate host build, not a Charon target directory or a binary
    # installed on the system. No build artifacts inside the checkout.
    with tempfile.TemporaryDirectory(dir=w) as cargo:
        cmd = ['cargo', 'build', '--offline', '--locked', '--bin', 'b3sum', '--target', host]
        if prof == 'release':
            cmd.append('--release')
        run(cmd, cwd=root, env=dict(env, CARGO_TARGET_DIR=cargo), out=w / 'cli-build.log', timeout=240)
        binary = Path(cargo) / host / ('debug' if prof == 'dev' else 'release') / 'b3sum'
        digest = file_sha256(binary)
        count = compare(binary, rows, w, env)
        if prof == 'release' and host == target:
            binary.rename(w / 'tested-cli')
    return {'cli_sha256': digest,
            'examples': {'host': host, 'rows': count, 'sha256': sha256(rows.encode()).hexdigest()}}
