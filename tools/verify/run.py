#!/usr/bin/env python3
"""One-command, hash-pinned runner for b3sum's Rust-to-C2SP Lean 4 verification suite.

Used identically by normal users and GitHub Actions CI (Rule #8):

    python3 tools/verify/run.py                 # 130 claims (138 on Linux), both profiles and both checkers
    python3 tools/verify/run.py --controls      # also run planted semantic Rust fault controls
    python3 tools/verify/run.py --bootstrap-only

Downloads are verified by SHA-256 before extraction into `--toolchain-dir`
(default: ~/.cache/b3sum-lean-verify) and cached across runs.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

if not __debug__:
    raise SystemExit('b3sum verification requires Python assertions; do not use -O')

ROOT = Path(__file__).resolve().parents[2]
VER = ROOT / 'tools' / 'verify'

RUST_TOOLCHAIN = 'nightly-2026-11-25'
RUST_COMMIT = '739adecd444342128b4ef32cbbd8352856cb1651'
RUST_COMPONENTS = ('rustc-dev', 'rust-src', 'llvm-tools')

LEAN_VERSION = '4.36.0'
LEAN_COMMIT = '611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9'
AENEAS_TAG = 'nightly-2026.12.12-b89ab1e'

ARCHIVES: dict[tuple[str, str], dict[str, tuple[str, str]]] = {
    ('Linux', 'x86_64'): {
        'aeneas': (
            f'https://github.com/AeneasVerif/aeneas/releases/download/{AENEAS_TAG}/aeneas-linux-x86_64.tar.gz',
            'acb55c886c4a2619a37b00efa012c93d07e8b23edc1f3fc43c50a3d2fa121f52',
        ),
        'lean': (
            f'https://releases.lean-lang.org/lean4/v{LEAN_VERSION}/lean-{LEAN_VERSION}-linux.tar.zst',
            '2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb',
        ),
    },
    ('Linux', 'aarch64'): {
        'aeneas': (
            f'https://github.com/AeneasVerif/aeneas/releases/download/{AENEAS_TAG}/aeneas-linux-aarch64.tar.gz',
            '774e98b1d53b2a2f0df3fe85c1fa8df45c69ae9b7c3880732d44e3e38e98f06a',
        ),
        'lean': (
            f'https://releases.lean-lang.org/lean4/v{LEAN_VERSION}/lean-{LEAN_VERSION}-linux_aarch64.tar.zst',
            '35471998152191ef809418ce5bf61f8fc5f209e5e3be05b48bdc4949fdb3e726',
        ),
    },
    ('Darwin', 'arm64'): {
        'aeneas': (
            f'https://github.com/AeneasVerif/aeneas/releases/download/{AENEAS_TAG}/aeneas-macos-aarch64.tar.gz',
            'df6a7d041d5a6f38edb1a664895b1218e8f7861674f2f5376e53e59122eee720',
        ),
        'lean': (
            f'https://releases.lean-lang.org/lean4/v{LEAN_VERSION}/lean-{LEAN_VERSION}-darwin_aarch64.tar.zst',
            '49acada8749ad1343eff1224a3d2510ac61ed53363d37b5e738e8c587e7deabd',
        ),
    },
}

ENV_STRIP_EXACT = frozenset({
    'RUSTFLAGS',
    'RUSTC',
    'RUSTC_WRAPPER',
    'RUSTC_WORKSPACE_WRAPPER',
    'RUSTC_BOOTSTRAP',
    'LEAN_PATH',
    'LEAN_SRC_PATH',
    'LEAN_SYSROOT',
})
ENV_STRIP_PREFIXES = (
    'CARGO_PROFILE_',
    'CARGO_BUILD_RUST',
    'CARGO_ENCODED_RUST',
)


def host_key(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    sys_name = system or platform.system()
    mach = (machine or platform.machine()).lower()
    if mach in ('amd64', 'x86_64'):
        mach = 'x86_64'
    elif mach in ('arm64', 'aarch64'):
        mach = 'arm64' if sys_name == 'Darwin' else 'aarch64'
    key = (sys_name, mach)
    if key not in ARCHIVES:
        supported = ', '.join(f'{s}/{m}' for s, m in sorted(ARCHIVES))
        raise RuntimeError(f'unsupported host {sys_name}/{mach} (supported: {supported})')
    return key


def file_sha256(path: Path) -> str:
    h = sha256()
    with path.open('rb') as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected: str, label: str = '') -> None:
    got = file_sha256(path)
    if got != expected:
        raise RuntimeError(f'SHA-256 mismatch for {label or path.name}: expected {expected}, got {got}')


def download_verified(url: str, dest: Path, expected_sha256: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        try:
            verify_sha256(dest, expected_sha256, dest.name)
            return dest
        except RuntimeError:
            dest.unlink()
    part = dest.with_name(dest.name + '.part')
    try:
        subprocess.run(['curl', '-fsSL', '--retry', '3', '-o', str(part), url], check=True)
        verify_sha256(part, expected_sha256, url)
        part.replace(dest)
    except Exception:
        part.unlink(missing_ok=True)
        raise
    return dest


def extract_zstd_tar(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ['tar', '--zstd', '--strip-components=1', '-xf', str(archive), '-C', str(dest)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if res.returncode == 0:
        return
    zstd = shutil.which('zstd')
    if not zstd:
        raise RuntimeError(
            f'failed to extract {archive.name} with `tar --zstd` and `zstd` is not on PATH: '
            f'{res.stderr.decode(errors="replace").strip()}'
        )
    with subprocess.Popen([zstd, '-dc', str(archive)], stdout=subprocess.PIPE) as dec:
        assert dec.stdout is not None
        subprocess.run(['tar', '--strip-components=1', '-xf', '-', '-C', str(dest)], stdin=dec.stdout, check=True)
        dec.stdout.close()
        if dec.wait() != 0:
            raise RuntimeError(f'zstd decompression failed for {archive.name}')


def ensure_gnu_timeout(shim_dir: Path, base_path: str) -> Path | None:
    def supports_k(cmd: str) -> bool:
        try:
            return subprocess.run(
                [cmd, '-k', '1s', '5s', 'true'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0
        except OSError:
            return False

    timeout_bin = shutil.which('timeout', path=base_path)
    if timeout_bin and supports_k(timeout_bin):
        return None
    gtimeout = shutil.which('gtimeout', path=base_path)
    if gtimeout and supports_k(gtimeout):
        shim_dir.mkdir(parents=True, exist_ok=True)
        link = shim_dir / 'timeout'
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(gtimeout)
        return shim_dir
    raise RuntimeError('GNU `timeout -k` is required (on macOS, install via `brew install coreutils`).')


def proof_env(
    base_env: dict[str, str],
    aeneas_dir: Path,
    lean_bin: Path,
    cargo_home: Path,
    extra_bin: Path | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in base_env.items():
        if k in ENV_STRIP_EXACT or k.startswith(ENV_STRIP_PREFIXES):
            continue
        if k.startswith('CARGO_TARGET_') and k.endswith('_RUSTFLAGS'):
            continue
        env[k] = v
    env['RUSTUP_TOOLCHAIN'] = RUST_TOOLCHAIN
    env['AEB'] = str((aeneas_dir / 'backends' / 'lean').resolve())
    env['LEANBIN'] = str(lean_bin.resolve())
    env['CARGO_HOME'] = str(cargo_home.resolve())
    prefix = [str(aeneas_dir.resolve()), str(lean_bin.resolve())]
    if extra_bin is not None:
        prefix.append(str(extra_bin.resolve()))
    old_path = env.get('PATH', '')
    env['PATH'] = os.pathsep.join(prefix + ([old_path] if old_path else []))
    return env


def ensure_rust_toolchain() -> None:
    if not shutil.which('rustup'):
        raise RuntimeError('`rustup` is required on PATH to install pinned ' + RUST_TOOLCHAIN)
    have = subprocess.run(['rustc', f'+{RUST_TOOLCHAIN}', '-vV'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if have.returncode != 0 or f'commit-hash: {RUST_COMMIT}' not in have.stdout:
        print(f'[bootstrap] installing rustup toolchain {RUST_TOOLCHAIN}...', flush=True)
        subprocess.run([
            'rustup', 'toolchain', 'install', RUST_TOOLCHAIN,
            '--profile', 'minimal', '--component', ','.join(RUST_COMPONENTS),
        ], check=True)
    else:
        comp_out = subprocess.check_output(['rustup', 'component', 'list', '--toolchain', RUST_TOOLCHAIN, '--installed'], text=True)
        missing = [c for c in RUST_COMPONENTS if not any(line.startswith(c) for line in comp_out.splitlines())]
        if missing:
            subprocess.run(['rustup', 'component', 'add', '--toolchain', RUST_TOOLCHAIN, *missing], check=True)
    vv = subprocess.check_output(['rustc', f'+{RUST_TOOLCHAIN}', '-vV'], text=True)
    if f'commit-hash: {RUST_COMMIT}' not in vv:
        raise RuntimeError(f'rustc +{RUST_TOOLCHAIN} commit mismatch; expected {RUST_COMMIT}:\n{vv}')


def ensure_lean(toolchain_dir: Path, url: str, expected_sha256: str) -> Path:
    lean_root = toolchain_dir / f'lean-{LEAN_VERSION}'
    lean_bin = lean_root / 'bin'
    marker = lean_root / '.verified-sha256'
    required = ('lean', 'leanexport', 'leanchecker', 'leanchecker-paranoid')
    if (marker.is_file() and marker.read_text().strip() == expected_sha256 and
            all((lean_bin / tool).is_file() for tool in required)):
        ver = subprocess.check_output([str(lean_bin / 'lean'), '--version'], text=True)
        if LEAN_COMMIT in ver:
            return lean_bin
    dl = toolchain_dir / 'downloads' / Path(url).name
    print(f'[bootstrap] downloading & verifying Lean {LEAN_VERSION}...', flush=True)
    download_verified(url, dl, expected_sha256)
    tmp_dir = toolchain_dir / f'.lean-{LEAN_VERSION}.tmp'
    shutil.rmtree(tmp_dir, ignore_errors=True)
    extract_zstd_tar(dl, tmp_dir)
    shutil.rmtree(lean_root, ignore_errors=True)
    tmp_dir.replace(lean_root)
    ver = subprocess.check_output([str(lean_bin / 'lean'), '--version'], text=True)
    if LEAN_COMMIT not in ver:
        raise RuntimeError(f'Lean commit mismatch; expected {LEAN_COMMIT}, got: {ver.strip()}')
    for tool in required:
        if not (lean_bin / tool).is_file():
            raise RuntimeError(f'missing {tool} in pinned Lean installation')
    marker.write_text(expected_sha256 + '\n')
    return lean_bin


def ensure_aeneas(toolchain_dir: Path, lean_bin: Path, url: str, expected_sha256: str) -> Path:
    aeneas_root = toolchain_dir / f'aeneas-{AENEAS_TAG}'
    lean_backend = aeneas_root / 'backends' / 'lean'
    marker = aeneas_root / '.ready.json'
    if marker.is_file():
        try:
            meta = json.loads(marker.read_text())
            if (
                meta.get('sha256') == expected_sha256
                and meta.get('lean_commit') == LEAN_COMMIT
                and (aeneas_root / 'aeneas').is_file()
                and (lean_backend / '.lake' / 'packages' / 'mathlib').is_dir()
                and (lean_backend / '.lake' / 'build' / 'lib' / 'lean' / 'Aeneas.olean').is_file()
            ):
                return aeneas_root
        except (ValueError, OSError):
            pass
    dl = toolchain_dir / 'downloads' / Path(url).name
    print(f'[bootstrap] downloading & verifying Aeneas {AENEAS_TAG}...', flush=True)
    download_verified(url, dl, expected_sha256)
    tmp_dir = toolchain_dir / f'.aeneas-{AENEAS_TAG}.tmp'
    shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True)
    subprocess.run(['tar', '-xzf', str(dl), '-C', str(tmp_dir)], check=True)
    shutil.rmtree(aeneas_root, ignore_errors=True)
    tmp_dir.replace(aeneas_root)

    lake = str(lean_bin / 'lake')
    env = os.environ.copy()
    for k in ('LEAN_PATH', 'LEAN_SRC_PATH', 'LEAN_SYSROOT'):
        env.pop(k, None)
    env['PATH'] = f'{lean_bin}{os.pathsep}{env.get("PATH", "")}'
    print('[bootstrap] fetching pinned Mathlib cache & building Aeneas Lean prelude...', flush=True)
    subprocess.run([lake, 'exe', 'cache', 'get'], cwd=lean_backend, env=env, check=False)
    subprocess.run([lake, 'build', 'Aeneas'], cwd=lean_backend, env=env, check=True)
    marker.write_text(json.dumps({'sha256': expected_sha256, 'lean_commit': LEAN_COMMIT}) + '\n')
    return aeneas_root


def ensure_cargo_cache(cargo_home: Path) -> None:
    cargo_home.mkdir(parents=True, exist_ok=True)
    lock_src = ROOT / 'Cargo.lock'
    lock_hash = file_sha256(lock_src)
    marker = cargo_home / '.fetched-lock-sha256'
    if marker.is_file() and marker.read_text().strip() == lock_hash:
        return
    print('[bootstrap] populating clean Cargo cache from Cargo.lock...', flush=True)
    env = os.environ.copy()
    env['CARGO_HOME'] = str(cargo_home.resolve())
    subprocess.run(['cargo', f'+{RUST_TOOLCHAIN}', 'fetch', '--locked', '--manifest-path', str(ROOT / 'Cargo.toml')], env=env, check=True)
    marker.write_text(lock_hash + '\n')


def outside_repo(path: Path) -> Path:
    path = path.expanduser().resolve()
    if path.is_relative_to(ROOT):
        raise ValueError(f'choose a directory outside the repository: {path}')
    return path


def fresh_dir(path: Path | None, prefix: str) -> Path:
    if path is None:
        base = outside_repo(Path(tempfile.gettempdir()))
        return Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    folder = outside_repo(path)
    folder.mkdir(parents=True, exist_ok=False)
    return folder


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain-dir', type=Path, default=Path.home() / '.cache' / 'b3sum-lean-verify')
    parser.add_argument('--out-dir', type=Path, help='keep artifacts in a NEW directory outside the repository')
    parser.add_argument('--target', type=str, default=None)
    parser.add_argument('--jobs', type=int, default=min(4, max(1, (os.cpu_count() or 2) // 2)))
    parser.add_argument('--controls', action='store_true', help='also run the planted semantic Rust fault controls')
    parser.add_argument('--compact', action='store_true',
                        help='with --out-dir and --controls: keep the certificates, summary and rejection logs, '
                             'not each successful control workspace')
    parser.add_argument('--bootstrap-only', action='store_true')
    parser.add_argument('--use-env-tools', action='store_true', help='use already-provisioned AEB/LEANBIN/charon/aeneas from env')
    args = parser.parse_args(argv)

    if args.jobs < 1:
        parser.error('--jobs must be positive')
    if args.compact and not (args.out_dir and args.controls):
        parser.error('--compact requires --controls and --out-dir')
    if args.out_dir is not None:
        outside_repo(args.out_dir)
    if args.use_env_tools:
        aeb = Path(os.environ['AEB']).resolve()
        env = proof_env(os.environ, aeb.parents[1], Path(os.environ['LEANBIN']), Path(os.environ['CARGO_HOME']))
        assert Path(env['AEB']) == aeb, 'AEB must be the backends/lean directory of the pinned Aeneas'
    else:
        tc_dir = outside_repo(args.toolchain_dir)
        tc_dir.mkdir(parents=True, exist_ok=True)
        archives = ARCHIVES[host_key()]
        ensure_rust_toolchain()
        lean_bin = ensure_lean(tc_dir, *archives['lean'])
        aeneas_dir = ensure_aeneas(tc_dir, lean_bin, *archives['aeneas'])
        cargo_home = tc_dir / 'cargo-home'
        ensure_cargo_cache(cargo_home)
        extra_bin = ensure_gnu_timeout(tc_dir / 'bin', os.environ.get('PATH', ''))
        env = proof_env(os.environ, aeneas_dir, lean_bin, cargo_home, extra_bin=extra_bin)

    if args.bootstrap_only:
        print('[bootstrap] ready')
        return 0

    own_tmp = args.out_dir is None
    out_dir = fresh_dir(args.out_dir, 'b3sum-verify-')
    try:
        t0 = time.monotonic()
        cmd = [sys.executable, '-I', '-B', '-u', str(VER / 'check.py'), str(out_dir / 'check')]
        if args.target:
            cmd += ['--target', args.target]
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        if args.controls:
            ccmd = [sys.executable, '-I', '-B', '-u', str(VER / 'controls.py'), str(out_dir / 'controls'),
                    '--jobs', str(args.jobs), '--baseline', str(out_dir / 'check')]
            if own_tmp or args.compact:
                ccmd.append('--discard')
            if args.target:
                ccmd += ['--target', args.target]
            subprocess.run(ccmd, cwd=ROOT, env=env, check=True)
        if not own_tmp:
            summary = json.loads((out_dir / 'check/summary.json').read_bytes())
            release = summary['profiles']['release']
            if summary['target'] == release['examples']['host']:
                staged = out_dir / 'check/release/tested-cli'
                verify_sha256(staged, release['cli_sha256'])
                cli = staged.rename(out_dir / 'b3sum')
                print(f'[b3sum-verify] tested host CLI: {cli} (SHA-256 {release["cli_sha256"]})')
        print(f'[b3sum-verify] ALL DONE in {time.monotonic() - t0:.1f}s')
        return 0
    finally:
        if own_tmp:
            shutil.rmtree(out_dir, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
