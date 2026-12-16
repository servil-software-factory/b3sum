# b3sum Rust-to-C2SP Lean 4 Verification (`tools/verify/`)

Source-level formal verification of unmodified `b3sum` Rust code against the
definitive C2SP `Blake3.lean` specification (`spec/Blake3.lean`, SHA-256
`ef233d0586e1ba85ea3634be9fefb6721937504579ec50d73b47f300d092fd65`), using
Charon (`0.1.341`), Aeneas (`nightly-2026.12.12-b89ab1e`), and Lean `4.36.0`
(`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`) with `leanchecker` and
`leanchecker-paranoid` replay on both `dev` and `release` Cargo profiles.
The Rust pin is `nightly-2026-11-25` (`739adecd444342128b4ef32cbbd8352856cb1651`).
The specification is the copy from [BLAKE3 at 6ac8736d](https://github.com/servil-software-factory/BLAKE3/blob/6ac8736db36153a994c2316abac5e88ff2ca451a/c2sp/BLAKE3/Blake3.lean),
BLAKE3 `0d17626c61d735db104858545e5dfc9607704e72b0a6b824e1215254c75db183`.

## What bytes does a standard hash print?

The byte specification is [Layout.record](Layout.lean). Let `d` be the
first `length` bytes of the C2SP digest, `h` their lowercase ASCII hex,
and `name` the **displayed** name. For `Hash` with seek zero and length
0 through 32 inclusive, including either endpoint:

| Selection | Record |
|---|---|
| Raw | `d`, no newline |
| Digest only | `h` then LF |
| GNU | `h`, two ASCII spaces, `name`, LF |
| BSD | `BLAKE3 (` then `name` then `) = ` then `h` then LF |

Only named records get a leading backslash, and only when the escape
service returns owned text. For a borrowed reply the actual Unix caller
keeps the original lossy display. Raw and digest-only need no path or
escape response. This does not prove that a lossy display identifies a
unique file or that the service correctly escapes hostile input.

- [Hex.encoded](Hex.lean) checks the actual table, both nibbles, loop and
  two writes per byte on **any** slice and destination of twice its length.
  [Printer.lean](Printer.lean) checks `print_hash_output`, including the
  capturing callback and first-error propagation. With room and no line
  flushing, `Layout.queued` gives the exact buffer contents without any
  assumption that stdout works.
- [Writes.exact_writes](WriteTrace.lean) gives an **iff** between a normal
  return (including an error) and a finite history of a stateful callback.
  Every offer is precisely the remaining nonempty suffix. A positive reply
  counts at most that suffix, including on an over-report. `Interrupted`
  keeps the suffix but advances callback state. Zero requests a `WriteZero`
  error; every other error stops the loop unchanged. Infinite interruptions
  need not terminate. [Stdout.lean](Stdout.lean) checks the Unix closure's
  fd **1**, slice, separate count, signed result, last-error lookup, flush
  bits and poison latch. The error constructor itself is a service.
- [Delivery.hash_to_stdout](Delivery.lean) composes `hash_slice_32`, the
  printer and a caller flush on printer success. Either pool choice, all
  three hash modes, and both line policies are covered. Start with a healthy
  buffer of at most 32 KiB; the record length plus 32 KiB must fit in
  `usize`, **not** necessarily in the buffer. This includes pressure flushes,
  direct oversized requests and previously buffered bytes. Successful returns
  account for precisely the old bytes followed by the record. An error
  credits a **strict prefix**, clears and poisons the buffer; subsequent
  `write_bytes` and `flush` refuse it, so they cannot repeat that prefix.
  `wrote_any` records whether any bytes have been credited, including before
  this operation. If the descriptor service always reports positive progress
  on nonempty offers the composition terminates successfully.
- [Input.printed](FileOutput.lean) substitutes the actual positioned hash
  result, including **prefix plus counted tail** on promotion. `printable`
  constructs a joint witness with a one-byte-at-a-time writer. The [receipts](Receipt.lean)
  concern bytes **credited by replies** in a pure model; they do not observe
  a device or guarantee durable storage. These are explicit compositions,
  not an extraction of `main`, path selection or the final process exit.

## What a returned verdict means

At `check::emit_checked_result`, **a file hashing error cannot become an
`Ok(true)` verdict**. On a digest, any returned Boolean is exactly the
comparator's reply. This holds even for non-quiet checks, escaped filenames,
full or poisoned buffers and failed writes. A reporting error, panic or
divergence is *not* a returned Boolean. The result does not promise that
stdout worked or that the CLI always produces a verdict.

[Verdict.lean](Verdict.lean) composes this with `hash_slice_32`: under the
BLAKE3 contract, `true` means the expected digest equals the C2SP digest of
the actual input slice, and `false` means they differ. This needs no
`HostContract`. It does not prove path resolution, complete file reads,
checkfile parsing, the final process exit code, or authenticity of a manifest.

[Window.lean](Window.lean) and [Emission.lean](Emission.lean) prove that the
generic XOF output loop, given a valid reader and positive capacity, calls
its emitter on consecutive C2SP bytes starting at the requested offset. A
partial block excludes the previous buffer suffix. A callback error after
any successful prefix is returned unchanged as an I/O error. The 4096-byte
buffered example uses the extracted `OutBuf::write_bytes` as an explicit
callback, **not** an extraction of the `write_raw_output` capture or a proof
that the OS received those bytes.

## When is the input complete?

- **`fill`**: a returned EOF requires a nonempty read that actually returned
  `Ok(0)`. A full buffer is not EOF. Neither is a pause for the next packet:
  if the original capacity can hold the configured minimum, every read
  requests at least that many bytes. With a smaller buffer there is no such
  guarantee. `Interrupted` retries; other errors propagate. No assertion that
  the OS chose a safe minimum, or that the reader told the truth about EOF.
- [Packet.lean](Packet.lean) checks the three read sites and slice loans.
  [ReadTrace.lean](ReadTrace.lean), [Fill.lean](Fill.lean) and
  [ReadBack.lean](ReadBack.lean) give an **iff** between a return and a
  finite history of the actual reader. The reported bytes are precisely the
  concatenation of successful prefixes in order. The reader may inspect or
  change the unused suffix, even on `Interrupted`, EOF and errors. It must
  return normally at the reader boundary (including `io::Error`), preserve
  the offered extent, report at most that many bytes and preserve its live
  state invariant. We do not assume a fixed trace or error schedule. Infinite
  interruptions need not terminate.
- **`finish_positioned_hash`**: [Capped.lean](Capped.lean) proves the
  positioned read falls back to sequential input only for `ESPIPE` with
  **no bytes in the returned buffer**. A read error after accumulating bytes
  cannot become an accepted prefix in the explicit reporting composition.
  [Promote.lean](Promote.lean) and [FileResult.lean](FileResult.lean) check
  the 4 MiB cap, EOF vs promotion, the prefix update, the positioned reader's
  starting offset, exact byte total and cursor-mode bit. With a correct
  counted tail update and the library contract, the digest covers the whole
  returned buffer **followed by** those tail bytes. A failed tail read is
  returned, not replaced by the digest of the buffer.
- **Additionally on Linux**: [LinuxRead.lean](LinuxRead.lean) and
  [LinuxEof.lean](LinuxEof.lean) check `cached_then_plain` and the small
  sequential caller. The probe starts with the extracted `RWF_NOWAIT = 8`.
  A zero on that probe continues in waiting mode at the same position; it
  cannot establish EOF. Under fitting read counts, every returned `Eof`
  has a finite path to a zero-flags, zero-count read before capacity. Real
  waiting errors other than `Interrupted` and `ESPIPE` do not become cache
  misses. The negative-reply step quantifies over any one error; the pure
  loop model holds the last-error observation fixed, not a varying OS errno.

These are separate source proofs. The bridge through the thread-local
`update_from_counted` loop and channels is **not** extracted. We check the
input boundary and the reporting composition, not the full file-to-CLI path.

## One-command reproduction

```sh
python3 tools/verify/run.py                       # both profiles and kernel replays
python3 tools/verify/run.py --jobs 3 --controls   # include the target's Rust fault controls
python3 tools/verify/test_verify.py               # fast completeness and pinning tests
```

To run the exact release executable compared with Lean, choose a new
output directory outside the checkout, leave the sources unchanged and run:

```sh
python3 tools/verify/run.py --controls --compact --out-dir ../b3sum-check &&
  ../b3sum-check/b3sum --no-names README.md
```

After all requested checks pass on the host target, the runner rechecks
that executable's SHA-256 and moves it into place without rebuilding.
`check/summary.json` records `profiles.release.cli_sha256` beside the
source and proof digests. Cross-target runs leave out this executable.
The proofs cover selected source paths under the contracts below. The
comparisons test that particular build; they do not verify the compiler,
the executable or every CLI path.

The default is the host target: **130 claims and 64 planted Rust faults**
for macOS, **138 claims and 68 planted Rust faults** for Linux (CI includes
all Linux claims). For cross-checks with a provisioned Rust std target, use
`--target x86_64-unknown-linux-gnu`, for example. On cross-target builds
Charon passes `-Zno-link` to rustc for this binary crate: we check the
source, not a linked executable.

**Additional executable check, not a proof of the binary:** For each
profile, [examples.py](examples.py) builds the actual `b3sum` CLI for the
**host** (including during cross-checks) in a separate temporary directory.
It compares stdout byte-for-byte with 120 [Lean examples](fixtures/Compare.lean)
computed from `c2spDigest` and `Layout.record`: all three modes, four
formats, ten input/output length pairs including zero and block/chunk
boundaries, plain names and names containing LF and a backslash. The
unkeyed empty-input digest must also match the official test vector.
Target, host, comparison count and transcript digest are separate entries
in the summary. `examples.log` retains the expected bytes as JSON lines.

Use `--out-dir NEW_PATH` outside the checkout to retain `check/summary.json`,
the two `check/{dev,release}/proof.ndjson` exports, logs and
`controls/controls_summary.json`. Add `--compact` to `--out-dir NEW_PATH
--controls` to retain certificates and each rejection log without keeping
every control build. Without `--out-dir` the results are temporary. The runner
checks the target and profile flags in Charon's output, verifies local source
bytes, checks the adaptations below, and builds the generated functions
and proofs with warnings as errors. [certificate.py](certificate.py) checks
required paths in the exported proof terms, including a separate traversal
from `Delivery.emit` that does not follow theorem bodies. These are syntactic
dependency checks, not a substitute for checking the statements and terms.

A control must change the translated operations, compile all prerequisites
and reach exit 1 with a proof diagnostic at the designated Lean module.
The input and new output controls also require the disputed terms in the
actual failed goal. No credit for lints alone, unrelated mixed errors,
compiler/extractor failures, timeouts or crashes. Examples include altering
a hex digit, double-crediting short writes, a wrong descriptor, losing a
write error, changing the named-record delimiter and truncating raw output.

## Verified scope (40 unmodified `b3sum` roots, 42 on Linux)

| Module | `b3sum` Rust functions | Key theorems |
| --- | --- | --- |
| `Hex.lean`, `Output.lean` | `encode_hex_stack`, `OutBuf::check_poison`, `write_hash_text` | `Hex.encoded`, `check_poison_exact`, `hex_request` |
| `Writes.lean`, `WriteTrace.lean`, `Stdout.lean` | `write_all_with`, `write_all_stdout`, `OutBuf::flush` | `Writes.exact_writes`, `completes`, `Stdout.descriptor`, `exact_stdout`, `failure` |
| `Layout.lean`, `Printer.lean` | `filepath_to_string`, `write_formatted_line`, `print_hash_output` | `Layout.formatted`, `print`, `hash_record`, `queued` |
| `Receipt.lean`, `Drain.lean`, `Delivery.lean`, `FileOutput.lean` | Dispatcher or positioned entry point, printer and flush | `Delivery.hash_to_stdout`, `successful`, `fatal`, `Input.printed`, `printable` |
| `Packet.lean`, `ReadTrace.lean`, `Fill.lean`, `ReadBack.lean` | `fill` | `Packet.safe`, `exact_reads`, `eof_observed`, `error_observed`, `retry_eof`, `packet_tail` |
| `Capped.lean`, `Promote.lean`, `FileResult.lean` | `file_end::finish_positioned_hash` and helpers | `Input.fallback`, `more_error`, `promoted`, `finish`, `partial_never_matches`, `reported`, `possible` |
| `LinuxRead.lean`, `LinuxEof.lean` | `file_end::{cached_then_plain, hash_small_sequential}` | `Cache.negative`, `blocking_error`, `wait_after_probe`, `positive`, `eof`, `Input.small` |
| `Contract.lean` | `Blake3Contract` / `HostContract` boundary | `runtime_consistent` (constructive witness that boundary contracts are jointly consistent) |
| `Dispatch.lean` | `Args::{is_standard_32, check, output_format, len, seek, quiet}`, `hash_slice_32`, `update` | `args_{is_standard_32,check,output_format,len,seek,quiet}_exact`, `hash_slice_32_c2sp`, `update_c2sp`, `streaming_update_split_c2sp` (exact C2SP `Blake3` digest in `Hash`, `Keyed`, and `DeriveKey` modes across every serial/multithreaded `use_pool_for` split) |
| `Output.lean` | `output::is_terminal_hazard`, `OutBuf::{wrote_any, is_line_flushed, is_poisoned, finish_line, write_bytes, flush}`, `output::write_hash_text` | `is_terminal_hazard_exact` (C0/DEL/C1/Unicode-bidi), `ascii_printable_safe`, `outbuf_poisoned_refuses_{flush,write}`, `outbuf_flush_{ok,err_poisons}`, **all 4 `OutBuf::write_bytes` paths** (`buffered`, `flush_and_buffer`, `flush_err_poisons`, `oversized_direct_{ok,err_poisons}`), `write_hash_text_c2sp` |
| `Check.lean` | `check::{hex_half_byte, is_stdin_role, ParsedCheckLine::display_str, emit_checked_result}` | `hex_half_byte_exact` (exact lowercase `[0-9a-f]` decoder), `check_is_stdin_role_exact`, `parsed_check_line_display_{escaped,plain}`, `emit_checked_result_{match_quiet,match_verbose,mismatch,err_never_accepts}`, **`end_to_end_hash_and_check_c2sp`** (`--check` accepts `Ok true` iff `expected` equals the exact C2SP `Blake3` digest of `input`) |
| `Verdict.lean` | `check::emit_checked_result`, `hash_slice_32` | `report_verdict`, `report_error_never_true`, `report_true_iff`, `quiet_accept_exact`, `hash_report_c2sp`; no assumptions on successful formatting/writes or buffer state |
| `Window.lean`, `Emission.lean`, `Buffered.lean` | `output::for_each_output_block`, `OutBuf::write_bytes` | `reader_consistent`, `xof_prefix`, `window_split`, `chunks_flatten`, `emit_zero`, `emit_blocks_c2sp`, `emit_blocks_error`, `emit_buffered_c2sp`, `emit_poisoned` |
| `Order.lean` | `OrderedCollector::{new, insert_and_drain, finish}`, `args::is_option_like`, `win_glob::{is_ws, fold_ascii_u16}` | `ordered_collector_drain_ordered`, `ordered_collector_insert_and_drain_exact`, `ordered_collector_stops_on_false`, `ordered_collector_finish_{ok,incomplete_panics}`, `args_is_option_like_exact` (`"-"` stays stdin), `win_glob_is_ws_exact`, `win_glob_fold_ascii_u16_{exact,idempotent}` (overflow-free & surrogate-preserving) |
| `Outboard.lean` | `args::reject_duplicate`, `outboard::{value, node, finish_tree}` | `args_reject_duplicate_exact`, `outboard_value_{whole,last}`, `bao_preorder_length` (`64 * (N - 1)` bytes), **`outboard_node_eq_bao_preorder`** (exact pre-order Bao-tree emission with right-edge pass-through skipping), **`outboard_finish_tree_exact`** (end-to-end bottom-up layer reduction + top-down Bao pre-order serialization + C2SP `Blake3.output` root digest for every `whole_groups >= 1`), `outboard_finish_tree_single_pair` |

## From compiler output to Lean

The adapter [output_lower.py](output_lower.py) first checks that all `libc`
paths refer to one external namespace from the same `libc-0.2.191` source
root. Charon can call this crate `libc` or `libc#1` depending on the host.
It records the original ordinal and normalizes just that root index to zero
in both copies of each path. Mixed ordinals fail. No item ID, operand or
call changes, and the same external signature pins apply on both hosts.

Three further changes are local to the output code in structured LLBC.
Aeneas at the pinned revision cannot join the two
shared constant loans at the encoder loop head, translate the two-byte
`Repeat`, or represent `dyn Error` in a conversion dictionary. No partial
translation is used. For each profile keep `b3sum.llbc` as emitted with
`--no-dedup-serialized-ast` and `adapted/b3sum.llbc` as translated. Verify
the JSON round trip, undo the recorded edits and require structural equality
with the original. The summary records both SHA-256s and the observed bytes.

1. Instantiate the exact immutable 16-byte `HEX` initializer at its two
   reads. Both must be shared array indexing followed by a byte copy.
   Account for *all* uses of each reference and its aliases across the
   function. No identity observation, mutable use or escaping loan allowed.
   The proof checks the original table and the two actual lookup values.
2. Expand the repeated byte of the GNU separator into a two-element byte
   array at both sites. Preserve whichever byte the Rust provided. Lean,
   not the lowerer, requires spaces.
3. At the two opaque `io::Error::new(&str)` calls, remove the unsupported
   `Into<Box<dyn Error + Send + Sync>>` type witness and unused opaque
   `From` conversion. Keep both value arguments, kind and message. The
   model supplies the constructor's result without inspecting a `dyn` value.

[check.py](check.py) checks the external signature templates, **never**
imports their axioms, and checks the local output translation inventory.
Its reversible Lean binding supplies the two service parameters, qualifies
two calls and two patterns shadowed by `output` and `args`, and types
`FnOnce(&mut OutBuf)` with `BorrowOnce` at two positions. The generated
closure and all five calls already return the new buffer as well as the
reply. On release the mixed-width `u8 >> 4i32` needs an explicit low-32-bit
count cast; `Hex.split_byte` checks the result of both actual operators.
These checks narrow the trusted adaptations. They do not prove Charon,
Aeneas, the JSON reader, Rust borrow semantics or the adapters correct.

## Explicit boundary & TCB

- **`Blake3Contract`** abstracts `blake3-servil` / `blake3-servil-core` hash, hasher, equality and tree operations. A live hasher needs cumulative input length below 2⁶⁴, including both parts of a split update. No identity assumption on the mutable borrow return: applying it to the updated state must yield the specified state.
- **`ReaderContract`** specifies `OutputReader::fill` for the three modeled modes (`Plain`, `Keyed`, `DeriveKey`), with message length and `position + requested length` below 2⁶⁴. The [BLAKE3 repository](https://github.com/servil-software-factory/BLAKE3) checks related library paths against the same C2SP specification; this suite does not mechanically link that proof to a particular binary or native kernel.
- **`HostContract`** supplies availability of pool decisions, escaping and formatting where required. It no longer supplies poisoning or hex encoding. The output compositions require only the particular pool choice and (for named output) responses to the lossy path and escape calls. The lower-level `OutBuf` lemmas condition on actual `write_all_stdout` replies; `Delivery` connects those replies to the descriptor model. `is_terminal_hazard` proves the predicate, not the entire escaping implementation.
- **`FileCalls`** supplies the packet minimum, OS error observations, file reads, `read_capped_with`, `pread_at` and `update_from_counted`. The instantiated `&mut File` and `&mut PreadReader` calls return `(reply, hasher, reader)`, unlike the generic by-value template. The checker verifies both call shapes; the adapter models both writebacks. The `Read` dictionary for `&mut R` delegates to `R`. No proof of allocation, descriptor identity, actual OS cursor movement, file stability, which paths the CLI selects or correctness of any I/O service. `Input.report` explicitly hands the returned hash or converted error to `emit_checked_result`.
- **Unix writes:** `FileCalls.write` sees an `i32` descriptor, a slice value carried through `as_ptr` and the void cast, and the count passed by Rust. It models no address, FFI or memory safety. Its replies on identical arguments and `last` are fixed within one pure execution. Use `Writes.exact_writes` for stateful schedules, including interruptions followed by progress. Relating reported prefixes to physical writes requires truthful service replies, including no unreported progress on errors. No Windows stdout claim.
- **Soundness:** Zero `sorry`, zero custom axioms (each claim uses a subset of `{propext, Classical.choice, Quot.sound}`), `-DwarningAsError=true`, audited `dev` vs `release` `profile_delta` (42 wrapping arithmetic sites in release, 44 on Linux, 0 `massert`; compare operands and operators after accounting for repeated temporaries), and independent replay from the same export using `leanchecker` and `leanchecker-paranoid`.
- **Outside source-level scope (modulo):** Cargo/build system, `rustc`, LLVM, Rust stdlib, OS syscalls, and hardware.
