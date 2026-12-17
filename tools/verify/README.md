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

## What can one checkfile read return?

[Rule 5](../../what_does_check_do.md#formal-rules) limits one record to
**1,048,576 bytes including the first LF, if any**. Consider the logical
unread bytes. Take through that LF, or take all the bytes if no LF remains.
At the `read_check_line_bounded` boundary, under the buffered-reader laws
below, the [default-limit composition](Manifest/Progress.lean) gives:

| First frame | Normal response at the reader boundary |
| --- | --- |
| No bytes left | `Ok(None)` |
| Over the limit | Record error, even if only its discarded tail was invalid |
| Nonempty, in range, invalid UTF-8 | Record error |
| Nonempty, in range, valid UTF-8 | Exactly these bytes as text, including any CR and LF |

A bare LF is a one-byte frame, **not** EOF. A final unterminated line can
also be text. An oversized line is drained through LF or EOF, not handed
on as a shorter line. The next read starts at the **first unconsumed
byte**, even after a record error. A non-retryable read error during the
drain takes precedence: it is an outer I/O error. A valid frame is not
necessarily a valid checksum entry. The [parser result](#which-lines-can-pass-the-parser)
below addresses the next step. Path selection, batching, checkfile
authenticity and the process exit code remain separate.

- [Scan](Manifest/Scan.lean) checks the constant and both actual Rust
  callbacks. [Step](Manifest/Step.lean) checks each consume, subtraction,
  slice bound and append, including at equality. Only `Interrupted`
  retries, with the new reader state but no new bytes.
- [Line.exact](Manifest/Record.lean) is an **iff**, over *any* buffered
  reader, initial vector and `usize` limit (including zero). A return,
  including either kind of error, requires a finite [history](Manifest/Trace.lean)
  of actual fill and consume calls, and every such history suffices.
  The old vector contents are cleared. [Line.storage](Manifest/Replay.lean)
  describes what remains: the longest initial sequence of **whole consumed
  portions** fitting the budget. A discarded portion need not fit even in
  an empty buffer, so do not assume the vector is full after an error.
  The limit is on retained bytes, not allocated capacity or reader buffers.
- [Line.record and Line.fatal](Manifest/Stream.lean) relate that history to
  a finite stream. `Faithful` means an empty offer signals actual EOF,
  errors consume no bytes, and consuming any legal prefix advances by
  exactly that prefix. This is about logical data, not a descriptor's
  physical position. [Line.returns and Line.resumes](Manifest/Progress.lean)
  also give termination and a second read with the same buffer under a
  sufficient progress law (successful fills and consumes). `arbitrary_chunks`
  constructs such a reader for every finite byte list and positive chunk
  width. Infinite interruptions need not terminate.
- `Line.standard` explicitly passes the extracted `MAX_CHECK_LINE_BYTES`
  to the extracted reader, not a translation of `collect_check_batch`.
  `Line.at_limit` checks that composition. The [stdlib models](Manifest/FunsExternal.lean)
  traverse with the supplied predicate, invoke the supplied `map_or`
  callback, model static formatting literally and model `from_utf8` with
  Lean's byte validator, returning the original bytes on success. The
  result is stated with `ByteArray.IsValidUTF8` (Unicode scalar encoding).
  This assumes the corresponding Rust library behavior, not a proof of
  its implementation. The [extraction check](#reader-control-flow) matters too.

## Which lines can pass the parser?

For a Rust `&str`, [Parse.grammar](Parse/Grammar.lean) proves **both
directions**: `parse_check_line` returns a given entry successfully if
and only if the entire text has one of these forms, with that entry's
exact digest and name. This is a description of the checked Unix code,
not a proposal for a new checkfile format.

```text
[marker]hex  name[CR][LF]
[marker]BLAKE3 (name) = hex[CR][LF]
```

- `hex` is the **64 lowercase hexadecimal digits** spelling all 32
  returned bytes in order. The first form has two literal spaces after
  it. The tagged form has a literal `BLAKE3 (` prefix and the **last**
  `) = ` separator. A name can itself contain either separator, leading
  spaces or a trailing space. [Segments](Parse/Segments.lean) proves that
  the parser recovers both fields even then. [Readback](Parse/Readback.lean)
  accounts for each delayed store through the mutable iterator. Both the
  length constant and `Hash::from` come from the locked dependency.
- The name text on the wire has no NUL, U+FFFD, C0, DEL, C1 or the
  listed bidi controls (see [Guard](Parse/Guard.lean)). Without a marker,
  the path is exactly that text and is nonempty. A backslash **in** the
  name is then literal. A single leading backslash **before** the record
  requests decoding. `unescape` must return the given path from this
  name text. Even a successful reply is refused if empty or containing
  NUL or U+FFFD. The displayed text keeps the marker and original spelling,
  not any decoded controls. This first result is parametric in the
  decoder. [Escape.entry](Decode/Link.lean) supplies the extracted one.
- At most one LF and then at most one CR are removed. So `CR CR LF` is **not** another spelling of `CR LF`.
  [Formal rules 5 and 6](../../what_does_check_do.md#formal-rules) use
  broader wording for trimming and a shorter list of escapes than the
  current implementation. The checked language below includes `\t`,
  `\xHH` and `\u{...}`.

[Links](Parse/Links.lean) checks the connections. `framed` feeds the
exact successful `Line.standard` text into this parser under the reader
laws above. `roundtrip` accepts `Layout.record` for either full-width
named format given the stated name and decoding conditions. `plain`
requires **no** decoder behavior. `display` checks the actual
`ParsedCheckLine::display_str` projection when the input fits `usize`.
`returned` and `verdict` use the parsed expected digest in the locked
comparison and serial check below.

**One quiet check, from the buffered reader to the verdict.** `Parse.quiet`
characterizes success of the [explicit call sequence](Parse/Links.lean)
`Passed`. [Escape.quiet](Decode/Link.lean) does so for `Compared`, the
same calls with the extracted decoder, not an assumed decoding reply. Assume a faithful reader with progress (`Ready`), serial
selection, a fitting context and the lower contracts below. Do not
assume a successful read, parse, hash or report. For a given entry and
supplied data slice, the sequence returns `Ok(true)` exactly when:

1. The first frame fits the limit and is a nonempty UTF-8 record of the
   above form for that entry, with the indicated decoding reply if marked.
2. The displayed text is the original spelling, and the reporter's escape
   service returns a value for it. Even a quiet check calls this service.
3. The 32 parsed bytes equal the C2SP digest of the **entire supplied slice**.

On that success the output buffer is unchanged and the logical unread
bytes are exactly the suffix after that frame. The slice is an input to
this composition: the proof does **not** show which file supplied it. Nor
is this a proof of `collect_check_batch`, output sanitization, `main`, or
that the manifest lists all intended files. See the
[parser translation boundary](#parser-extraction).

## Which file name does a marked record mean?

A leading `\` **before** the digest or `BLAKE3 (` marks the whole record.
Only the name field is decoded. For example, a marked `one\ntwo` names a
file with a newline in its name. A marked `one\\ntwo` and an unmarked
`one\ntwo` both name a file with a literal backslash and letter `n`.
The decoder does not process its output a second time.

- [Token and Reads](Decode/Lang.lean) specify the language without byte
  cursors or a loop. A backslash must start `\n`, `\r`, `\t`, `\\`,
  `\xHH` (two lowercase hex digits, value **0–127**), or `\u{H…}`
  (**one to six** lowercase hex digits, counting leading zeroes, and a
  valid Unicode scalar). Other characters are literal. No `\x80`,
  uppercase hex digits, surrogates or values above U+10FFFF. The first
  `}` ends the Unicode token.
- [Complete](Decode/Complete.lean) proves **success iff** all the input
  has this reading, and **`Invalid backslash escape` iff** it has none.
  A bad last escape cannot return an otherwise valid prefix. For UTF-8
  input fitting `usize`, both loops finish in the value model and the
  decoded UTF-8 byte length cannot increase. The [hex](Decode/Hex.lean)
  and [Unicode](Decode/Unicode.lean) arguments distinguish byte positions
  from scalar counts. [Digits](Decode/Digits.lean) connects the shift and
  bitwise OR to place values, including release wrapping arithmetic.
- A legal escape need not be a legal name. For instance `\x00` and
  `\u{fffd}` decode, but the parser then rejects NUL and U+FFFD. The
  [linked grammar](Decode/Link.lean) checks both stages. `display_str`
  keeps the marker and wire spelling, so it does not put a decoded
  newline in the label. This is not a guarantee about visual appearance
  or the bytes eventually delivered to a terminal.

**From named output back to a comparison.** Consider a nonempty lossless
Unix name without NUL or U+FFFD, full 32-byte output, seek zero, GNU or
BSD text. The [canonical spelling](Decode/Spelling.lean) uses short
escapes, two lowercase digits for other ASCII controls, and four for the
listed C1 and bidi controls. [Output](Decode/Output.lean) shows that under
this spelling the parser recovers the original name and digest. Canonical
display labels identify unique **text** within the size bound. This does
not say that every accepted spelling is canonical or names a unique file.

[Frame](Decode/Frame.lean) counts the UTF-8 bytes of the displayed label
(including the marker), plus **67 bytes** for GNU or **77 bytes** for BSD,
including LF. No earlier byte in the packet is LF. A name can print but
make the line too long to check. [Escape.transfer](Decode/Roundtrip.lean)
relates the serial printer's output receipt to a quiet comparison on a
separate reader, even with different lower services and a different data
slice. Given the same packet followed by **any** suffix, a quiet pass is
possible exactly when the line fits the 1 MiB cap and both slices have the
same full C2SP digest in the same mode. `recheck` also identifies the
parsed path, label, unchanged buffer and unread suffix on success.

This assumes serial selection on both sides, the stated worker and reader
laws, buffer headroom at the producer and a returning terminal service for
the label at the receiver. [Path display and output escaping](Layout.lean)
**must supply** the specified canonical spelling. The Rust output escaper
is tested, not proved here. A write receipt is not proof that a packet
arrived. Equal digests are not proof of identical files. See the
[decoder extraction](#decoder-extraction) and check the process status.

## Which input does the serial hash actually check?

On a returned `true` from the serial `hash_slice_32` → `emit_checked_result`
composition, **all 32 expected bytes equal the C2SP digest of that slice**.
`false` means a mismatch. This covers plain, keyed and derive-key modes.
It does not assume an honest answer from a library-wide hash or equality
oracle. A context's UTF-8 length must fit `usize`. Check the exit status
and use an independently trusted manifest: a matching digest does not tell
you who supplied it or which file a path names.

- [Schedule.decision](core/Schedule.lean) proves the actual `use_pool_for`
  selection. At any observed width, slices **below** 512 KiB stay serial;
  width one suffices at every size. An existing width above one switches
  at 512 KiB inclusive. Zero means uninitialized: at 4 MiB inclusive the
  caller requests up to 1,024 workers, then tests the actual reply. The
  proof does not assume initialization succeeds.
- [Locked.no_pool](core/Join.lean) proves the digest for the first two
  cases. `Locked.digest` handles *any* serial selection. Other slots of
  `B3sumRuntime`, including the parallel methods, remain arbitrary.
  [Locked.returned](core/Report.lean) does not even require serial selection:
  for a digest or file error from any source, a returned `true` means the
  result was exactly `Ok(expected)`, and conversely for a Boolean return.
  `Locked.verdict` and `Locked.quiet` connect this to the serial digest and
  the exact quiet success condition. [Locked.file_verdict](core/Positioned.lean)
  starts at a successful positioned read reporting EOF under the same
  width/size conditions. It covers the complete **returned** buffer with
  the correct count and cursor bit, not a presumed length from metadata.
- [Locked.stdout](core/Report.lean) reaches the standard record and
  reported write history below. Neither it nor the serial verdict depends
  on `Blake3Contract` or `HostContract`. The more general theorems for
  *both* pool choices still require the relevant library contracts.
- **Locked-core startup and short inputs (0–1,024 B):** [Publication](core/Publication.lean),
  [Initialize](core/Initialize.lean) and [Short](core/Short.lean) extract
  `crate::initialize`, `Platform::detect`, `Platform::record`, `is_initialized`,
  `self_test::{ensure,ensure_slow,run}` and `Sme2Turn::take` from locked
  `blake3-servil-core` and check `blake3-servil`'s direct re-export of
  `initialize`. `Launch.first` observes uncontended `claim → checks → complete`
  order, exact PID tag, high-byte preservation and atomic orderings;
  `Launch.reused` proves warm reuse; `Launch.too_early` proves pre-init
  `hash` panics even with a nonzero high byte; `Serial.local_turn` proves
  small inputs never touch `SME2_BUSY`. For slices and raw contexts up to
  1,024 B, `Locked.short_{digest,verdict,quiet,stdout,file_verdict}`,
  `Parse.short_quiet`, `Escape.short_quiet` and `Escape.short_transfer`
  start from cold `initialize()` and need **only** `Serial.Single` and a
  pool-width read (`certificate.py` mechanically forbids `Serial.Lower`,
  `Prefetch`, `Many`, `Compression` and `Acquires` on all `SHORT_ROOTS`).
  This models uncontended source call order only; concurrency, lost-race
  retries, `run_checks`, hardware memory ordering, allocation, compilation
  and final linkage remain outside the proof.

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
`HostContract`. The [parser joins](Parse/Links.lean) use the locked
comparison instead. Neither proves path resolution, complete file reads,
the final process exit code or authenticity of a manifest.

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

Use Python 3.11+ (`tomllib`), `rustup`, `curl`, `tar` with zstd support
and GNU `timeout` (`brew install coreutils` on macOS). The runner provisions
the pinned tools on Linux x86-64/AArch64 and macOS arm64. Use a clean Cargo
cache for the locked packages. Verification reads but never edits registry
sources. Cross-target extractions also need the pinned nightly's Rust std
for that target.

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

The same host executable must pass the output, digest, framing, parser
**and escape** checks below. After all requested checks pass on the host target, the
runner rechecks that executable's SHA-256 and moves it into place without
rebuilding.
`check/summary.json` records `profiles.release.cli_sha256` beside the
source and proof digests. Cross-target runs leave out this executable.
The proofs cover selected source paths under the contracts below. The
comparisons test that particular build; they do not verify the compiler,
the executable or every CLI path.

The default is the host target: **354 claims and 123 planted Rust faults**
for macOS Arm64, **362 claims and 126 planted Rust faults** for Linux x86-64
(127 on Linux Arm64; CI includes all Linux x86-64 claims and controls). For cross-checks with a provisioned Rust std target, use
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
[Equal.lean](fixtures/Equal.lean) separately evaluates the target comparison
for the official empty digest, each of 256 single-bit flips and a common
bit flipped in any two of four 64-bit words. Python checks all 263 inputs
and decisions independently. The host `--check` CLI must report the right
lines, warning and exit status, with and without `--quiet`. These are not
foreign CPU tests on a cross build.

Thirteen additional `--check` cases per profile exercise the actual host
CLI against independently specified output, diagnostics and status. They
include an empty file, CRLF, bare LF, an unterminated final line, a UTF-8
name straddling byte offset 65,536, a truncated sequence and lines at
1 MiB − 1, 1 MiB and 1 MiB + 1. In-range runs of `x` must reach the
format parser rather than the oversize error. Check a named success after
an oversized or invalid frame. `records.json` includes the input hashes.

[Grammar.lean](fixtures/Grammar.lean) supplies 64 accepted check lines:
eight names × both formats × four endings. Independently check every
byte in Python, including the two digests (empty input and `abc`) and
spacing. Test those files, plus 36 invalid lines, in a clean temporary
directory. Require exact stdout, stderr **and status**. For example, a
bad path must fail at the expected guard, not by trying to open the wrong
file. `grammar.log` and `parse.json` retain the fixture and transcripts.

[Escapes.lean](fixtures/Escapes.lean) evaluates the canonical record and
label on 102 names in both formats. Python checks all 204 records and byte
costs independently. Compare the actual producer and normal and quiet
consumers on 198 portable lines, then check 195 other spellings and 176
precise rejections followed by a good line. Cover all 256 `\xHH` values.
Three scalars (U+2065, U+D7FF, U+10FFFF) are not portable file names on
APFS. Always test them and four alternate spellings with a trailing
escaped NUL: only the **post**-decoding NUL error suffices. No adaptive
skips. The ten transcripts in `escapes.json` record status and both
output hashes. `packets.log` contains the numeric Lean fixture.

Use `--out-dir NEW_PATH` outside the checkout to retain `check/summary.json`,
the two `check/{dev,release}/proof.ndjson` exports, logs and
`controls/controls_summary.json`. Add `--compact` to `--out-dir NEW_PATH
--controls` to retain certificates and each rejection log without keeping
every control build. Without `--out-dir` the results are temporary. The runner
checks the target and profile flags in Charon's output, verifies local source
bytes, checks the adaptations below, and builds the generated functions
and proofs with warnings as errors. [certificate.py](certificate.py) checks
required paths in the exported proof terms, including a separate traversal
from `Delivery.emit`, `Locked.printRun`, `Locked.checkRun`, the parser,
`Parse.Passed`, the decoder, `Escape.linked` and `Escape.Compared` that
does not follow theorem bodies. It rejects calls into the specification or example
implementations from the linked executions. The proof traversal also
rejects the old whole-library and host contracts in these serial results.
These are syntactic dependency checks, not a substitute for checking the
statements and terms.

A control must change the translated operations, compile all prerequisites
and reach exit 1 with a proof diagnostic at the designated Lean module.
The input, output, checkfile and serial controls also require disputed
terms in the actual failed goal. Thirteen parser controls check delimiters,
field order, both nibble operations, the locked conversion, raw and decoded
name checks, the escape marker and displayed text. Require each changed
program's own control-flow check and 17 specific disagreements across the
suite, including both branches of the post-decoding checks. Eleven decoder
controls require 18 disagreements, including a replaced final suffix,
trailing backslash guard, wrong byte advances, reused nibble, non-ASCII byte,
seventh Unicode digit, changed shift, masked scalar and wrong error.
The 15 serial controls include wrong pool thresholds,
a changed context flag, a parent counter, a flipped key bit, a digest load
at the wrong offset and an XOR that lets two differences cancel. No credit for lints alone, unrelated mixed errors,
compiler/extractor failures, timeouts or crashes. Examples include altering
a hex digit, double-crediting short writes, a wrong descriptor, losing a
write error, changing the named-record delimiter and truncating raw output.

## Locked source and native boundaries

[locked.py](locked.py) checks the `blake3-servil` → `blake3-servil-core`
→ `blake3-servil-version` dependency chain against `Cargo.lock`, the three
SHA-256-pinned `.crate` archives and the unpacked Cargo files. The locked
version is `0.20.0+5d7c17810c5c5d1cd4ccf6d8df2e6f29d504d822` (core archive
`7c228752fe5d5886ec5c7ac3b915c969931eb6e5cb340631e3348f8f281726dc`).
Extract the library as a local crate for both MIR profiles. The isolated
manifest omits only dev dependencies and sets the caller's abort profiles;
check the resulting offline dependency resolution. No Rust changes or
pre-generated Lean function bodies. Match the four application boundaries
by Rust path, source file, declaration line and opacity against **fresh**
core and pool extractions. The parser also checks the locked `OUT_LEN`
and `From<[u8; 32]>` call sites against their extracted definitions.
The adapter adds service parameters, qualifies shadowed `platform` and
`domain` paths, checks the single `transmute` site inside `Platform::detect`
and converts only the release PID shift count cast with an exact inverse.
Account for 13 checked versus wrapping operations and Arm's extra dev-only
prefetch check. It also verifies that `blake3-servil`'s authenticated crate
re-exports `blake3_servil_core::initialize` directly. The two extra slices
use unmodified LLBC.

- [Publication](core/Publication.lean) and [Initialize](core/Initialize.lean)
  check the locked core's uncontended `initialize()` on both x86-64 (tags
  3–5) and Arm64 (tags 6–7): acquire/relaxed loads, high-byte preservation,
  PID owner tag, claim-before-self-test order (`claim → checks → complete`),
  release publication, completion store, pre-initialization panic even with
  a nonzero high byte, and re-entry. [Short](core/Short.lean) and
  `Serial.local_turn` prove short inputs (0–1,024 B per slice and raw
  context) bypass turn atomics, prefetch, parent compression and all batch
  workers. `Locked.short_{digest,stdout,verdict,quiet,file_verdict}` and
  `Parse.short_quiet` start from cold `initialize()` and depend only on
  `Single` and a pool-width read (`certificate.py` forbids `Serial.Lower`,
  `Prefetch`, `Many`, `Compression` and `Acquires` in these proofs).
  `run_checks`, concurrent races, hardware memory ordering, and the single-chunk
  worker itself remain external.
- [Modes](core/Modes.lean) proves `convenience::hash_with`, including
  first-stage context hashing and the actual little-endian key load. The
  [serial proof](core/Serial.lean) follows the 16 KiB turn request and
  uses the returned platform. The [tree proof](core/Walk/Hash.lean) checks
  the split, counters, scratch ranges, odd tails, ordered children and
  root selection. [Parent](core/Parent.lean) and [Encode](core/Encode.lean)
  check all parent arguments and output serialization. The borrowed
  iterator models in [Api/Calls](core/Api/Calls.lean) supply the mixed
  `zip` operation missing from the pinned generic prelude.
- `Serial.Lower` still assumes successful detection and acquisition,
  the Arm prefetch service on the requested range, the one-chunk worker
  for inputs through 1,024 bytes, parent compression, and the batch
  contracts in [Walk/Contract](core/Walk/Contract.lean). Arm has two
  optional shortcuts; the x86-64 methods actually decline. The witness
  `Serial.consistent` satisfies the premises; it is not a native kernel.
  No model of cleanup, concurrency, ABI, raw pointers or performance.
- [core_equality.py](core_equality.py) reads the locked `ct.rs` inline
  integer template instead of assuming `Hash::eq`. Its value model uses
  two readable 32-byte operands, unaligned little-endian loads, distinct
  scratch registers and the final zero test. [Compare](core/Compare.lean)
  proves that these actual operations test every byte, including the
  wrong-length refusal on the slice overload. No timing, physical memory,
  instruction encoding or register allocation proof.

The generic walk and byte arguments adapt the [BLAKE3 proof at f95876c6](https://github.com/jasonhadler25/BLAKE3/tree/f95876c682f9ef56b4a2644b7f9a89250162ceff/tools/verify/api).
The Rust here is from **this lockfile**, not that development tree.

## Application scope (40 main-slice roots, 42 on Linux, plus `use_pool_for`)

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

### Reader control flow

The pinned Aeneas cannot join the reader and vector loans at the nested
capacity check and cannot carry the escaping string borrow through the
loop join. Use a separate slice, the same Cargo source files and a checked
change of **structured LLBC**, not a rewritten Rust reader. Keep both
`Manifest/manifest.llbc` and `Manifest/adapted/manifest.llbc` per profile.
[manifest_lower.py](manifest_lower.py) factors the identical finish on
EOF and LF out of the loop. On these two exits only, construct an internal
`Ok(None)` tag with a fresh temporary (no reference, call or drop). The
fatal path keeps the original `Err(e)`. Distribute the tail containing
`consume`, the LF test and the backedge into the capacity branches. This
ends the reader loan before the join and keeps the Boolean fields typed.

Read back both files, reverse the edits and check recovery. Compare the
shared finish modulo statement and block labels only. Intern complete
instructions including arguments and unwind blocks, and selectors with
ordered branch headers, by their serialized values, **not** digest equality.
From the two separate plans, `Manifest/FlowCheck.lean` proves
`LineFlow.checked` using [Flow](Manifest/Flow.lean): the **entire decision
tree** of one iteration to return or the next iteration agrees. A real
result write must replace the marker before any return. The prefix before
the loop is unchanged. The tree check does not model individual operations,
borrow checking, compiler correctness or memory safety.

[manifest.py](manifest.py) checks the complete local inventory, external
templates, two release differences (position addition and remaining-space
subtraction) and reversible Lean bindings. Supply the service giving an
error's kind. Do not generate a second pair of colliding unused numeric
`discriminant` instances for `Error` and `ErrorKind`: keep both enums and
all constructors, and refuse any discriminant operation in this slice.
The execution audit follows both the raw reader and `Line.standard` through
their actual callbacks and library models and forbids calling the framing
specification or witness reader. Twelve Rust faults exercise the cap, LF,
retry, byte counts, consumption and error returns. Each must first pass the
control-flow check for its **own** translation and then reach a disputed
proof goal, not merely fail to translate.

### Parser extraction

As with the reader, re-extract **unmodified** source under both profiles.
The [adapter](parse_lower.py) and [binder](parse_line.py) deal with four
limitations of the pinned tool pair:

1. Foreign string-pattern searchers have unsupported generic associated
   types. Check the two concrete pattern dictionaries (character and
   shared string), retain those markers and all value operands, and
   leave search at the opaque stdlib boundary. The three callbacks see
   shared string views in a common lifetime scope. `ChunksExact` is an
   immutable snapshot of the digest text, separate from the mutable
   output array. Drop only its shared cursor lifetime, not the yielded
   references, any output loan or any writeback.
2. The sole zero-sized function item is the local `is_terminal_hazard`.
   Build its empty environment in a fresh slot instead of translating
   it as a function pointer. Require both `FnMut` and `FnOnce` bodies
   and actual calls. The known `Iterator` warnings concern just `zip`
   and `any`. Check the direct applications of the mixed zip model and
   the [short-circuiting character traversal](Parse/FunsExternal.lean).
   Both use the supplied callbacks and preserve state.
3. Factor four early returns whose entire cleanup suffix equals the
   continuation after the loop into breaks to that continuation. Keep
   the original result writes. Check exact recovery, including statement
   labels, and `ParseFlow.checked`: the complete decision trees before
   and after **this factoring** agree using the same `LineFlow` semantics
   as the reader. This comparison starts after the boundary adaptations;
   it does not verify their semantics.
4. The OCaml reader cannot decode the multibyte U+FFFD character literal.
   Check its sole site as an argument to `str::contains`. Run Aeneas
   **twice** with two distinct printable encodings at just this site.
   Read raw bytes (including NUL, CR, LF and backslash), restore each
   scalar by code point at its unique call and check the inverse. Require
   both translations to yield **identical bound Lean programs**. Also
   qualify the mixed zip bindings, omit one conflicting unused numeric
   discriminant instance and supply the decoder dictionary. Compare all
   eight wrapping arithmetic sites without normalizing delimiter spaces.

`Parse/parse.llbc`, the `adapted`, `raw`, `alternate` directories and
`gen/Parse` permit inspection per profile. Treat the binder, LLBC
adapter, string and iterator models as trusted. Borrowed UTF-8 is a
Lean string value, converted to bytes for the length and nibble checks;
no normalization, pointer, allocation, capacity or lifetime proof.
`parse_api.Decoder` is the sole local opaque service in this slice. The
next slice supplies it. No claim about Windows path separators or the
completeness of the CLI's file list.

### Decoder extraction

[decode.py](decode.py) matches the call site, actual callee, both loop
bodies and all six error callbacks. Require matching source bytes and
locations, a shared error type after comparing its declaration, identical
external signature pins in both profiles, and exact reversal of the
bindings. Never import template axioms. Verify each of the six raw LF,
CR, TAB or backslash sites against its role before spelling it by code
point. Keep the actual `i32` shift operand with an explicit count cast
for the release operation. Check all eleven wrapping sites.

The pinned translator does not support the character switch or a continue
from the inner loop to the outer loop. [decode_lower.py](decode_lower.py)
keeps the same borrowed cursor operations. Use the parser's concrete
pattern markers; remove only the opaque `Chars` shared lifetime, not the
mutable borrow at `next`. Then:

1. Test the same `Copy` of a local scalar with ordered equalities and a
   fresh Boolean. `DecodeFlow.lookup` checks the table for every scalar.
2. Transport the already written error across a break in a fresh owned
   `Option`. Restore it immediately. Exhaustion resumes the original
   scalar conversion, including the nine storage ends on invalid input.
3. Share only the common storage ends and return. Keep the different
   conditional drops on normal and error paths, including unwind code.

Keep `Decode/decode.llbc` and `Decode/adapted/decode.llbc`. Read both
back, reverse the edits, check labels and compare the two plans in
`gen/Decode/Plan.lean` using [DecodeFlow](Decode/Flow.lean). From each
loop head compare **all** paths to a backedge, other loop or return,
including the return-slot discipline. This proves equality of structured
work trees after the library boundary adaptations. It trusts identification
of the atoms and fresh-local moves, their semantics, and the Rust-to-Lean
pipeline. The [library model](Decode/FunsExternal.lean) uses UTF-8 byte
lengths and valid substring boundaries and assumes successful allocation.
It does not prove Rust's string implementation, memory use or exceptions.

## Explicit boundary & TCB

- **`Blake3Contract`** is the general interface for `blake3-servil` / `blake3-servil-core` hash, hasher, equality and tree operations. The linked `Locked` results above use the actual serial and comparator slices instead. A live hasher needs cumulative input length below 2⁶⁴, including both parts of a split update. No identity assumption on the mutable borrow return: applying it to the updated state must yield the specified state.
- **`ReaderContract`** specifies `OutputReader::fill` for the three modeled modes (`Plain`, `Keyed`, `DeriveKey`), with message length and `position + requested length` below 2⁶⁴. The [BLAKE3 repository](https://github.com/servil-software-factory/BLAKE3) checks related library paths against the same C2SP specification; this suite does not mechanically link that proof to a particular binary or native kernel.
- **`HostContract`** supplies availability of pool decisions, escaping and formatting where required. It no longer supplies poisoning or hex encoding. The output compositions require only the particular pool choice and (for named output) responses to the lossy path and escape calls. The lower-level `OutBuf` lemmas condition on actual `write_all_stdout` replies; `Delivery` connects those replies to the descriptor model. `is_terminal_hazard` proves the predicate, not the entire escaping implementation.
- **`FileCalls`** supplies the packet minimum, OS error observations, file reads, `read_capped_with`, `pread_at` and `update_from_counted`. The instantiated `&mut File` and `&mut PreadReader` calls return `(reply, hasher, reader)`, unlike the generic by-value template. The checker verifies both call shapes; the adapter models both writebacks. The `Read` dictionary for `&mut R` delegates to `R`. No proof of allocation, descriptor identity, actual OS cursor movement, file stability, which paths the CLI selects or correctness of any I/O service. `Input.report` explicitly hands the returned hash or converted error to `emit_checked_result`.
- **Unix writes:** `FileCalls.write` sees an `i32` descriptor, a slice value carried through `as_ptr` and the void cast, and the count passed by Rust. It models no address, FFI or memory safety. Its replies on identical arguments and `last` are fixed within one pure execution. Use `Writes.exact_writes` for stateful schedules, including interruptions followed by progress. Relating reported prefixes to physical writes requires truthful service replies, including no unreported progress on errors. No Windows stdout claim.
- **Soundness:** Zero `sorry`, zero custom axioms (each claim uses a subset of `{propext, Classical.choice, Quot.sound}`), `-DwarningAsError=true`, audited `dev` vs `release` `profile_delta` (42 wrapping arithmetic sites in release, 44 on Linux, 0 `massert`; compare operands and operators after accounting for repeated temporaries), and independent replay from the same export using `leanchecker` and `leanchecker-paranoid`.
- **Outside source-level scope (modulo):** Cargo/build system, `rustc`, LLVM, Rust stdlib, OS syscalls, and hardware.
