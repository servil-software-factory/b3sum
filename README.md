# b3sum

A command-line tool that prints [BLAKE3](https://blake3.io) hashes of files or
standard input, like `sha256sum` or `md5sum`. This is `blake3-servil`'s
`b3sum` (built on [blake3-servil](https://github.com/servil-software-factory/BLAKE3)).

<img src="docs/images/b3sum-epyc-1000-files.svg" alt="Hashing a tree of 1000 files on an AMD EPYC 9255: b3sums on every core and on one thread, beside sha1sum, sha256sum and md5sum, in GB/s" width="720">

## Contract

- **Supported targets (enforced at build time in `build.rs`):** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, and `x86_64-pc-windows-gnu`. Other targets are refused at compile time (use official upstream [BLAKE3 `b3sum`](https://github.com/BLAKE3-team/BLAKE3)).
- **Fail-closed CLI & crash-only invariants:** Exits `0` only when every requested file/check succeeds; returns non-zero on I/O errors, malformed checkfiles, or digest mismatches without printing a bogus positive verdict. Internal invariant and kernel-contract violations abort directly (`std::process::abort`) with zero fail-stop I/O ([SSF Manual Ch. 3](https://github.com/servil-software-factory/.github/blob/main/manual/03-crash-only.md)).
- **Caller obligations for live files:** Like `sha256sum` and upstream `b3sum`, `b3sum` does not lock input files. Pass `--no-mmap` when hashing concurrently modified files, or hash a filesystem snapshot if you need a guaranteed point-in-time digest (see [What b3sum reads](#what-b3sum-reads) and [SECURITY.md](SECURITY.md)).
- **Scope & verification limits:** Pre-1.0 CLI crate (`b3sums` on crates.io). See [QUALITY.md](QUALITY.md) and [SECURITY.md](SECURITY.md) for what is formally proved and what lies outside the verification boundary.

# Installation

## Prebuilt Linux and Windows binaries

Download `b3sum-VERSION-x86_64-unknown-linux-gnu`,
`b3sum-VERSION-aarch64-unknown-linux-gnu`, or
`b3sum-VERSION-x86_64-pc-windows-gnu.exe` and its `.sha256` and `.b3` digest
files from the
[releases page](https://github.com/servil-software-factory/b3sum/releases)
(earlier releases `0.9.0`–`0.11.0` were published from the `BLAKE3` monorepo;
`0.12.0` onward are tagged here with `git-bolt` digest-bound tags
`vX.Y.Z+blake3-<64-hex>`).
The Linux binaries are statically linked, and the Windows `.exe` imports only
built-in Windows OS DLLs (zero external runtime DLLs) and uses a parallel
positioned Win32 `ReadFile` (`OVERLAPPED`) engine with zero file-mapping locks.
Check the digest, make the binary executable on Linux, and move it to a
directory on your `PATH` as `b3sum` (or `b3sum.exe` on Windows):

```bash
sha256sum -c b3sum-VERSION-TARGET.sha256
chmod +x b3sum-VERSION-TARGET
```

## Verify a Linux or Windows binary by rebuilding it

The Linux and Windows release binaries are reproducible. From a checkout of a
release tag, rebuild into `dist/` in Docker or Podman (pass
`--target x86_64-pc-windows-gnu` for the Windows `.exe`), then compare your
rebuilt binary directly against the downloaded release binary (exit status `0`
means byte-for-byte identical):

```sh
docker run --rm -v "$PWD":/src -w /src "$(sed -n 's/^image //p' tools/b3sum-release.toolchain)" sh tools/b3sum-release-container.sh
docker run --rm -v "$PWD":/src -w /src "$(sed -n 's/^image //p' tools/b3sum-release.toolchain)" sh tools/b3sum-release-container.sh --target x86_64-pc-windows-gnu
cmp /path/to/downloaded/b3sum-VERSION-TARGET dist/b3sum-VERSION-TARGET
```

## Build from source

With [Rust and Cargo](https://doc.rust-lang.org/cargo/getting-started/installation.html):

- On Linux (recommended static build; use `aarch64-unknown-linux-gnu` on 64-bit
  Arm):

  ```bash
  RUSTFLAGS="-C target-feature=+crt-static" cargo install --locked b3sums --target x86_64-unknown-linux-gnu
  ```

- On macOS or Windows (x86-64 MSVC or GNU, zero C compiler and zero third-party
  runtime dependencies on Windows):

  ```bash
  cargo install --locked b3sums
  ```

The package name on crates.io is **`b3sums`** (the `b3sum` package is official
upstream BLAKE3). Installing `b3sums` puts the `b3sum` binary in `~/.cargo/bin`.

Packagers building a release binary from a tag checkout can run
`sh tools/b3sum-release.sh`. It builds from a fresh clone of the tag's commit
and writes `.sha256` and `.b3` digest files beside the binary.

# Example

```bash
b3sum foo.txt
```

Quick smoke example on a 1 GB file (for reproducible, cache-controlled native
benchmarks across warm/cold files and directory trees, see
[bench-hashes](https://github.com/servil-software-factory/bench-hashes/blob/main/METHODOLOGY.md)):

```bash
head -c 1000000000 /dev/zero > /tmp/bigfile
time sha256sum /tmp/bigfile
time b3sum /tmp/bigfile
```

# Usage

```
Usage: b3sum [OPTIONS] [FILE]...

Arguments:
  [FILE]...  Files to hash, or checkfiles to check

Options:
      --keyed                 Use the keyed mode, reading the 32-byte key from stdin
      --derive-key <CONTEXT>  Use the key derivation mode, with the given context string
  -l, --length <LEN>          The number of output bytes, before hex encoding [default: 32]
      --seek <SEEK>           The starting output byte offset, before hex encoding
                              [default: 0]
      --num-threads <NUM>     The most threads hashing at once [default: as fast as b3sum can]
      --no-mmap               Read every file and map none: a file that another program shortens
                              while b3sum hashes it then cannot stop the run
      --no-names              Omit filenames in the output (ignores --tag)
      --raw                   Write raw output bytes to stdout, rather than hex
      --tag                   Output BSD-style checksums: BLAKE3 ([FILE]) = [HASH]
  -c, --check                 Read BLAKE3 sums from the [FILE]s and check them
      --quiet                 Skip printing OK for each checked file
      --outboard <DIR>        Also write each file's outboard to DIR/<HASH>.obao4: its BLAKE3 tree
                              over 16 KiB chunk groups in bao-tree's pre-order form, for verified
                              streaming
  -h, --help                  Print help
  -V, --version               Print version

More information: README.md at
https://github.com/servil-software-factory/b3sum/blob/main/README.md
```

By default, `b3sum` uses all the CPU cores it is allowed: it hashes multiple
files in parallel and splits large files across threads. (`--raw` and `--tag`
cannot be combined.) When stdout is a
terminal, `b3sum` hashes and flushes each completed line in order so results
appear promptly; when stdout is redirected to a pipe or file, output is
buffered in 32 KiB chunks. On a Linux machine with several memory nodes, runs that use multiple threads
(or pass `--num-threads` > 1) apply best-effort CPU affinity to stay on one
node: the current node unless another valid node exposes at least twice as many
allowed CPUs (the library's README says more); single-threaded runs
(`--num-threads 1` or single-threaded paths such as one small regular file)
skip topology discovery and bind nothing. Pass `--num-threads 1` to use a
single thread. On Linux, `taskset -c LIST b3sum ...` pins `b3sum` to specific
CPUs.

See [What `--check` does](what_does_check_do.md) for checkfile rules (note: for
terminal safety, `b3sum` escapes ASCII C0/DEL controls, Unicode C1 controls,
and bidirectional overrides as `\t`, `\xHH`, or `\u{HHHH}` on stdout, stderr,
and `--check` output, and intentionally rejects raw control or bidirectional
characters in `--check` manifests fail-closed).

## What b3sum reads

`b3sum` hashes the file it opened. If the name is moved or given to another
file during the run, the file hashed is still the one that was opened.

**Hash files that are not changing.** `b3sum` takes no lock and no snapshot.
Any path that memory-maps a file relies on the underlying file not being
modified concurrently while `b3sum` hashes it (under Rust's memory model,
external in-place writes into a live shared mapping violate the immutability
contract of `&[u8]`, in addition to producing torn digests or `SIGBUS` on
truncation). Pass `--no-mmap` whenever hashing live, external, or potentially
changing files.

How much of the file is hashed depends on how `b3sum` takes it in:

- **Read** (files under 512 KiB, standard input that is a pipe or a terminal,
  every file with `--no-mmap`, and most files the page cache does not hold —
  note that `--outboard` on macOS maps regular files of 512 KiB or more unless
  `--no-mmap` is set): `b3sum` reads until
  the system says
  the file has ended. The size the file reported at the start is not used.
  So a file that reports 0 bytes and has some (as under `/proc`) is hashed
  whole.
- **Mapped** (other files of 512 KiB or more): `b3sum` hashes the bytes up to
  the size the file had when it was opened.

For standard 32-byte digests, standard input that is a file (`b3sum < file`) is
hashed as `b3sum file` is, read or mapped by the same rules, where it stands at
the file's start; from any other place (and in extended-output or `--outboard`
modes) it is streamed sequentially. Either way it is left at the file's end, as
a stream read to its end is.

Standard input is one stream, so name it once. Named again (`b3sum - -`), or
by another of its names under `/dev` or `/proc` — absolute or relative to the
working directory (`b3sum - /dev/stdin`, `cd /dev && b3sum - stdin`,
`b3sum /dev/stdin /dev/fd/0`) — it goes to the first of the names, reading
directly from standard input (including for inherited sockets and named FIFOs),
and the others find it at its end and hash no bytes. The entries of a checkfile
that name it are taken the same way, in the order of their lines. A name
for the pipe anywhere else (a link of your own) is taken for a file of its
own, and two readers of one pipe each get a part of it.
Where standard input is a regular file, another name for it (`/dev/stdin`,
`/dev/fd/0`) hashes that file independently from byte zero on both Linux and
macOS (using positioned reads on macOS so the shared descriptor offset is not
disturbed).

What happens when a file changes during the run:

| The file... | Read (including `--no-mmap` and `O_DIRECT`) | Mapped (`mmap`) |
|---|---|---|
| grows at its end | the added bytes are hashed if they arrive before `b3sum` reaches EOF | the added bytes are not hashed (mapped length is fixed at open) |
| is cut short | if `b3sum` had already read past the new end (or across parallel `O_DIRECT` regions), it prints the hash of the bytes it read: a file that never existed | when `b3sum` reads a truncated page past the new end, the OS terminates it via default `SIGBUS` (zero application fail-stop I/O, subject to OS core-dump policy) without printing a hash; if `b3sum` already finished reading those pages, or if the cut falls inside the file's last memory page (4 KiB on most x86-64/Linux hosts, 16 KiB on Apple Silicon) where unread tail bytes read as zeros, it prints the hash of a file that never existed |
| is overwritten in place | old bytes and new bytes may be mixed (and parallel `O_DIRECT` readers can visit different regions concurrently) | old bytes and new bytes may be mixed (and external writes into a live shared mapping violate `&[u8]` immutability) |

**Why `b3sum` does not try to detect concurrent modification automatically:**
like `sha256sum`, `md5sum`, and official `b3sum`, `b3sum` does not lock input
files or re-`fstat` them after reading. A post-read metadata check adds syscall
overhead to every hashed file while still missing same-size or same-mtime
in-place overwrites.

**How to hash files safely when writers may be active:**

- Pass `--no-mmap` whenever hashing live, external, or potentially changing
  files so truncation cannot trigger `SIGBUS` and concurrent writers cannot
  mutate a live shared mapping.
- If you need a guaranteed point-in-time digest of a file on a live filesystem,
  take a copy-on-write clone or filesystem snapshot first (for example APFS
  `cp -c`, Btrfs/XFS `cp --reflink=always`, or a ZFS/Btrfs/LVM snapshot) and
  hash the snapshot. Opt-in OS reflink/snapshot support in `b3sum` is tracked
  in [#550](https://github.com/servil-software-factory/BLAKE3/issues/550).

## Direct I/O for large cold files

On Linux, `b3sum` can read cold regular files with direct I/O (bypassing the
page cache) as an eligible optimization for standard digests (`--seek 0` with
length `<= 32`, including under `--no-mmap`) or `--outboard`, subject to size,
thread-budget, and filesystem support: a single cold file of 4 MiB or more
(using multi-threaded `O_DIRECT` when multiple threads are available, or
single-threaded `io_uring` + `O_DIRECT` with `--num-threads 1`), multiple cold
files of 32 MiB or more when at least 4 direct-I/O threads per file worker are
available (or 4 MiB or more with multiple threads when `io_uring` is
unavailable), or any eligible cold file of 4 MiB or more with `--outboard`. Bypassing the cache avoids extra memory copies and leaves the page cache undisturbed when hashing large sets of files
once. On a Ryzen 9700X with NVMe storage, hashing a cold 1 GiB file drops from
0.22 s through the page cache to 0.10 s with direct I/O (measured with
`bench-hashes`).

## Outboards for verified streaming

`--outboard DIR` writes each file's outboard tree to `DIR/<HASH>.obao4`. This
lets a streaming receiver verify any part of the file against its root hash as
that part arrives.

- The format matches `bao-tree`'s `PreOrderMemOutboard::create` with block size
  4 (16 KiB chunk groups): 64-byte parent nodes in pre-order, with no length
  prefix.
- Files of 16 KiB or less have no parent nodes, so no `.obao4` file is written.
- `DIR` must already exist.
- Works in plain mode and `--keyed` mode.
- Standard input (`-`), pipes, and non-mapped regular files stream in 16 KiB
  chunk groups, retaining only the tree's chaining values and parent nodes
  rather than buffering the whole input in memory (small regular files under
  512 KiB are read directly into a bounded buffer and promote to streaming if
  they grow past that cap).

```bash
$ mkdir outboards && b3sum --outboard outboards big.iso
5da5ad397cd129294c30f415b7d4e091b155a5faa37ba0b154ed10a5e5dbfca9  big.iso
$ ls outboards
5da5ad397cd129294c30f415b7d4e091b155a5faa37ba0b154ed10a5e5dbfca9.obao4
```

## Quality, testing, and security

This standalone CLI crate (`b3sums`) is pre-1.0 software maintained under the
[Servil Software Factory standards](https://github.com/servil-software-factory/.github/blob/main/profile/README.md)
and [Servil Software Factory Manual](https://github.com/servil-software-factory/.github/tree/main/manual)
([Chapter 1](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md),
[Chapter 2](https://github.com/servil-software-factory/.github/blob/main/manual/02-contracts-and-caller-obligations.md),
[Chapter 3](https://github.com/servil-software-factory/.github/blob/main/manual/03-crash-only.md)).
Supported build targets are `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`,
and `x86_64-pc-windows-gnu` (enforced in `build.rs`; for other platforms, see
official upstream [BLAKE3 `b3sum`](https://github.com/BLAKE3-team/BLAKE3)).
Static prebuilt release binaries cover Linux (`x86_64`, `aarch64`) and Windows
(`x86_64-pc-windows-gnu`); `aarch64-apple-darwin` and `x86_64-pc-windows-msvc`
are source-build targets tested in GitHub CI (`io_uring` and planted-fault
controls run on Linux). `--num-threads`
is capped internally at `max(64, 4 × CPUs)` up to `1024`. Incremental dev
`--version` stamps hash tracked files, staged index entries, and non-ignored
untracked files under tracked subdirectories (not unstaged root scratch files);
release scripts build from fresh `HEAD` clones.

### Verification scope and limits

| Check | What it verifies | Known limits |
|---|---|---|
| `cargo nextest run --locked --release` | Unit, CLI, `--check`, `--outboard`, PTY, FD-budget, and `io_uring` tests on all four GitHub-hosted CI targets | Runs on GitHub-hosted VMs (not dedicated native fleet hardware); BLAKE3 kernel proofs live in `blake3-servil-core`, not this crate |
| `python3 tools/verify/run.py --controls` (Python 3.11+) | [Lean 4 source verification](tools/verify/README.md): 354 claims and 123 planted faults on macOS Arm64; 362 claims and 126 planted faults on Linux x86-64 (127 on Linux Arm64). The [checkfile reader](tools/verify/README.md#what-can-one-checkfile-read-return) counts LF in the 1 MiB cap. The [parser](tools/verify/README.md#which-lines-can-pass-the-parser) checks both text layouts, 64 lowercase hex digits, the exact 32 expected bytes and the name. The [Unix decoder](tools/verify/README.md#which-file-name-does-a-marked-record-mean) consumes every escape exactly once or rejects the name. Under the stated output contract, a canonical full-width record within the cap recovers the original lossless name and digest. On the serial path check the actual locked BLAKE3 startup (`initialize`, claim-before-self-test order, publication, pre-init panic, reuse, small turn), tree, context, digest comparison and standard output records. For short inputs (0–1,024 B per slice and raw context), cold initialization through stdout, `--check`, positioned EOF and one quiet checkfile record needs only the single-chunk worker and pool-width read (`Serial.Lower` is not used). Also checks XOF and Bao ordering, packet reads, EOF vs limits and promotion to streaming. A zero from a Linux cache probe alone is not EOF. A failed write credits only a prefix and prevents another flush from repeating it. | [Contracts and limits](tools/verify/README.md#explicit-boundary--tcb): `run_checks`, native and single-chunk workers, uncontended startup replies, library services for parallel and incremental work, path display and **output** escaping, file services and what stdout reports. No proof of concurrency, manifest authenticity, the whole CLI, actual OS effects, compiler or executable. |
| `python3 tools/b3sum_controls.py` | 20 staged planted-fault controls on Linux (fd/ring/mmap/cancel/keyed/bounds/terminal-escaping regressions) | Targeted regression controls, not full repository-wide mutation coverage |
| `python3 tools/unsafe_reasons.py` | Proximity check that shipped `unsafe` sites carry a `Sound:` comment and shipped `debug_assert*!` carries `Debug-only:` | Syntactic check; does not prove soundness of `unsafe` blocks |
| `python3 tools/dependency_policy.py` & `controls` (`cargo-deny` / `cargo-vet`) | Dependency graph policy: the only third-party crate (`libc`) is exempted (not audited) in `supply-chain/config.toml`; `blake3-servil*` are published registry dependencies checksummed in `Cargo.lock` and audited in `supply-chain/audits.toml` | Rust toolchains are version-selected via `rustup` rather than manifest-hash-pinned; `--keyed` retains the 32-byte key in process memory until exit without zeroization or core-dump suppression |

This repository's code is written primarily by AI agents under human direction,
reviewed across rounds, with explicit human approval required for tags and
releases; no independent third-party human audit of this standalone CLI I/O
layer has been performed yet.

The Lean runner pins Rust `nightly-2026-11-25`, Charon `0.1.341`, Aeneas
`nightly-2026.12.12-b89ab1e` and Lean `4.36.0`. It also compares the actual
host CLI with 120 output examples, 263 digest comparisons, 13 framing
cases and 100 parser cases per profile. Additional transcripts check
198 named output lines, 195 other spellings and 176 rejected names,
including exact diagnostics and exit status. Those are tests, not a
proof of the binary.

Run the local verification checks from a checkout:

```bash
cargo fmt --all -- --check
cargo clippy --locked --bins -- -D warnings
cargo nextest run --locked --release
python3 tools/verify/test_verify.py
python3 tools/verify/run.py --controls  # C2SP proofs, both replays, CLI comparisons, Rust faults
python3 tools/unsafe_reasons.py
python3 tools/b3sum_controls.py         # Linux: 20 staged planted-fault controls
sh tools/ci-tools.sh cargo-deny cargo-vet
python3 tools/test_dependency_policy.py
python3 tools/dependency_policy.py
python3 tools/dependency_policy.py controls
python3 tools/test_release_artifacts.py
```

Please report suspected security vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/servil-software-factory/b3sum/security/advisories/new).
