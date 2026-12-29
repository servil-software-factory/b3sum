# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/servil-software-factory/b3sum/security/advisories/new) on `servil-software-factory/b3sum`, or by contacting the maintainer directly through the organization's security contact listed in [`servil-software-factory/.github`](https://github.com/servil-software-factory/.github).

Please include:
- The `b3sum --version` output and target platform (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, or `x86_64-pc-windows-gnu`).
- A minimal reproduction (command line, input/manifest bytes, and observed vs. expected output or exit status).

## Supported Versions & Honest Boundaries

`b3sums` is a **Pre-1.0 Candidate** on the path to `1.0` Official status (see [`servil-software-factory/.github/profile/README.md`](https://github.com/servil-software-factory/.github/blob/main/profile/README.md)). Active security fixes and advisories apply to the latest published `0.x` release line.

**What `b3sum` defends against:**
- Size hints never terminate reads (pseudo-files like `/proc` and growing files are read to real EOF; `O_DIRECT` and Windows parallel `ReadFile` issue a post-read 1-byte EOF probe and retry sequentially on detected length changes; sequential streaming itself cannot provide filesystem snapshot semantics against in-place writes or truncation of already-read bytes).
- Terminal control-sequence / bidirectional-override injection from hostile filenames, manifests, or OS diagnostics (`escape_terminal_text` & `is_terminal_hazard`).
- Memory exhaustion from hostile `--check` manifests (hard 1 MiB line cap + 8 MiB retained batch cap).
- Cross-platform Windows `--check` path-separator confusion (`\` normalized to `/` on output; `\` rejected post-unescaping on Windows).
- Glob-to-flag injection on Windows (unquoted wildcards expand in place only after option parsing finishes).
- Supply-chain tampering: zero third-party runtime dependencies on Windows, only `libc` on Unix, hash-pinned CI tools (`cargo-deny` + `cargo-vet`), and reproducible container-built Linux & Windows release binaries verified byte-for-byte.

**Honest limits:**
- Code and security audits are performed by AI agents (including independent cross-family high-reasoning reviews) under human direction and release approval; no independent external human security audit has been commissioned yet.
- On Unix, memory-mapped reads (`mmap`) assume the file is not truncated in place by another process while hashed; pass `--no-mmap` when hashing concurrently mutated files.
