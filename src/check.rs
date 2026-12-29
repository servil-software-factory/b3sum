//! `--check` manifest parsing, memory-bounded batching, and parallel verification.

use crate::file_end::{self, InputRole, StdinContext, StreamId};
use crate::output::{OutBuf, escape_terminal_text, is_terminal_hazard};
use crate::{Args, NAME, bail, ensure, err, format_err, hash_path_hash, hash_paths_32, min_packet_read_len};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};

fn hex_half_byte(b: u8) -> err::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => bail!("Invalid hex"),
    }
}

fn check_for_invalid_characters(utf8_path: &str) -> err::Result<()> {
    if utf8_path.contains('\0') {
        bail!("Null character in path");
    }
    if utf8_path.contains('\u{FFFD}') {
        bail!("Unicode replacement character in path");
    }
    Ok(())
}

fn unescape(mut path: &str) -> err::Result<String> {
    let mut unescaped = String::with_capacity(path.len());
    while let Some(i) = path.find('\\') {
        ensure!(i < path.len() - 1, "Invalid backslash escape");
        unescaped.push_str(&path[..i]);
        let rest = &path[i + 1..];
        let mut chars = rest.chars();
        match chars.next().unwrap() {
            'n' => {
                unescaped.push('\n');
                path = &rest[1..];
            }
            'r' => {
                unescaped.push('\r');
                path = &rest[1..];
            }
            't' => {
                unescaped.push('\t');
                path = &rest[1..];
            }
            '\\' => {
                unescaped.push('\\');
                path = &rest[1..];
            }
            'x' => {
                let bytes = rest.as_bytes();
                ensure!(bytes.len() >= 3, "Invalid backslash escape");
                let hi = hex_half_byte(bytes[1]).map_err(|_| format_err!("Invalid backslash escape"))?;
                let lo = hex_half_byte(bytes[2]).map_err(|_| format_err!("Invalid backslash escape"))?;
                let val = 16 * hi + lo;
                ensure!(val <= 0x7f, "Invalid backslash escape");
                unescaped.push(char::from(val));
                path = &rest[3..];
            }
            'u' => {
                let after_brace = rest.strip_prefix("u{").ok_or_else(|| format_err!("Invalid backslash escape"))?;
                let end = after_brace.find('}').ok_or_else(|| format_err!("Invalid backslash escape"))?;
                let hex = &after_brace[..end];
                ensure!((1..=6).contains(&hex.len()), "Invalid backslash escape");
                let mut cp: u32 = 0;
                for &b in hex.as_bytes() {
                    let nib = hex_half_byte(b).map_err(|_| format_err!("Invalid backslash escape"))?;
                    cp = (cp << 4) | u32::from(nib);
                }
                let ch = char::from_u32(cp).ok_or_else(|| format_err!("Invalid backslash escape"))?;
                unescaped.push(ch);
                path = &after_brace[end + 1..];
            }
            _ => bail!("Invalid backslash escape"),
        }
    }
    unescaped.push_str(path);
    unescaped.shrink_to_fit();
    Ok(unescaped)
}

#[derive(Debug)]
pub(crate) struct ParsedCheckLine {
    /// Original escaped display text (`\...`), allocated ONLY when the line was
    /// escaped. Ordinary unescaped paths display directly from `file_path` so
    /// each path is allocated once.
    pub(crate) escaped_display: Option<String>,
    pub(crate) file_path: PathBuf,
    pub(crate) expected_hash: blake3::Hash,
}

impl ParsedCheckLine {
    pub(crate) fn display_str(&self) -> &str {
        self.escaped_display.as_deref().unwrap_or_else(|| self.file_path.to_str().expect("checkfile paths are valid UTF-8"))
    }

    fn retained_bytes(&self) -> usize {
        self.file_path.capacity() + self.escaped_display.as_ref().map_or(0, String::capacity)
    }
}

pub(crate) fn parse_check_line(line: &str) -> err::Result<ParsedCheckLine> {
    // Strip at most one trailing LF and one preceding CR (handles Windows CRLF
    // manifests cleanly without silently eating extra control characters).
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    ensure!(!line.is_empty(), "Empty line");
    let stripped = line.strip_prefix('\\');
    let body = stripped.unwrap_or(line);

    // The tagged form first: it is told by its start and its last `) = `, and
    // its name may hold two spaces, which is how the other form is cut.
    let Some((hash_text, file_str)) = body.strip_prefix("BLAKE3 (").and_then(|s| s.rsplit_once(") = ")).map(|(p, h)| (h, p)).or_else(|| body.split_once("  "))
    else {
        bail!("Invalid check line format");
    };

    let mut hash_bytes = [0; blake3::OUT_LEN];
    let hex_bytes = hash_text.as_bytes();
    ensure!(hex_bytes.len() == 2 * blake3::OUT_LEN, "Invalid hash length");
    for (byte, pair) in hash_bytes.iter_mut().zip(hex_bytes.chunks_exact(2)) {
        *byte = 16 * hex_half_byte(pair[0])? + hex_half_byte(pair[1])?;
    }
    let expected_hash: blake3::Hash = hash_bytes.into();

    check_for_invalid_characters(file_str)?;
    ensure!(!file_str.chars().any(is_terminal_hazard), "Control or bidirectional character in check line");

    let (file_path_string, escaped_display) =
        if stripped.is_some() { (unescape(file_str)?, Some("\\".to_string() + file_str)) } else { (file_str.to_string(), None) };
    ensure!(!file_path_string.is_empty(), "empty file path");
    check_for_invalid_characters(&file_path_string)?;
    // On Windows, `b3sum` normalizes `\` to `/` on output; forbid `\` in
    // checkfile paths (post-unescaping) so a Unix checkfile containing a
    // literal `\` filename can never become a Windows directory separator.
    if cfg!(windows) && file_path_string.contains('\\') {
        bail!("Backslash in path");
    }

    Ok(ParsedCheckLine { escaped_display, file_path: file_path_string.into(), expected_hash })
}

fn emit_checked_result(display: &str, expected_hash: blake3::Hash, res: err::Result<blake3::Hash>, args: &Args, out: &mut OutBuf) -> err::Result<bool> {
    let safe_display = escape_terminal_text(display, false);
    let found_hash = match res {
        Ok(h) => h,
        Err(e) => {
            let err_text = e.to_string();
            let safe_err = escape_terminal_text(&err_text, false);
            out.write_bytes(format!("{safe_display}: FAILED ({safe_err})\n").as_bytes())?;
            out.finish_line()?;
            return Ok(false);
        }
    };
    // Constant-time comparison (`blake3::Hash::eq`).
    if expected_hash == found_hash {
        if !args.quiet() {
            out.write_bytes(safe_display.as_bytes())?;
            out.write_bytes(b": OK\n")?;
            out.finish_line()?;
        }
        Ok(true)
    } else {
        out.write_bytes(safe_display.as_bytes())?;
        out.write_bytes(b": FAILED\n")?;
        out.finish_line()?;
        Ok(false)
    }
}

/// Hard byte cap on one `--check` line (1 MiB, well above any OS path limit +
/// escapes + digest) so pointing `--check` at a giant newline-free file cannot
/// exhaust memory before reporting a parse error.
const MAX_CHECK_LINE_BYTES: usize = 1 << 20;

/// Hard byte budget on retained path/display payload across one `--check` batch
/// (8 MiB), so a manifest of up to `CHECK_CHUNK` long lines cannot retain
/// gigabytes of paths before hashing and draining.
const MAX_CHECK_BATCH_BYTES: usize = 8 << 20;

/// Ordinary batchable file entry: the `PathBuf` lives once in
/// `batch_paths[batch_idx]` (zero duplicate `PathBuf` clone); `escaped_display`
/// is `Some` only when the manifest line used backslash escaping.
pub(crate) struct BatchFile {
    escaped_display: Option<String>,
    expected_hash: blake3::Hash,
    batch_idx: usize,
}

/// One classified check record; `F` is `ParsedCheckLine` while pending and
/// `BatchFile` once admitted to a batch.
pub(crate) enum CheckRecord<F> {
    ParseErr(err::Error),
    Own(ParsedCheckLine),
    Stdin(ParsedCheckLine),
    File(F),
}

impl CheckRecord<ParsedCheckLine> {
    fn retained_bytes(&self) -> usize {
        match self {
            CheckRecord::ParseErr(_) => 64,
            CheckRecord::Own(p) | CheckRecord::Stdin(p) | CheckRecord::File(p) => p.retained_bytes(),
        }
    }

    fn map_file<G>(self, f: impl FnOnce(ParsedCheckLine) -> G) -> CheckRecord<G> {
        match self {
            CheckRecord::ParseErr(e) => CheckRecord::ParseErr(e),
            CheckRecord::Own(p) => CheckRecord::Own(p),
            CheckRecord::Stdin(p) => CheckRecord::Stdin(p),
            CheckRecord::File(p) => CheckRecord::File(f(p)),
        }
    }
}

/// Read one line from `reader` with a hard byte bound `max_bytes`, draining
/// any oversized remainder up to `\n` or EOF without allocating, and borrowing
/// validated UTF-8 directly from `raw`.
pub(crate) fn read_check_line_bounded<'a>(
    reader: &mut impl BufRead,
    raw: &'a mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Option<Result<&'a str, err::Error>>> {
    raw.clear();
    let mut too_long = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            break;
        }
        let newline = avail.iter().position(|&b| b == b'\n');
        let take = newline.map_or(avail.len(), |pos| pos + 1);
        if !too_long {
            too_long = take > max_bytes - raw.len();
            if !too_long {
                raw.extend_from_slice(&avail[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    if too_long {
        return Ok(Some(Err(format_err!("Check line exceeds maximum length"))));
    }
    if raw.is_empty() {
        return Ok(None);
    }
    match std::str::from_utf8(raw) {
        Ok(s) => Ok(Some(Ok(s))),
        Err(_) => Ok(Some(Err(format_err!("Invalid UTF-8 in check line")))),
    }
}

#[inline]
fn is_stdin_role(role: InputRole) -> bool {
    #[cfg(unix)]
    {
        matches!(role, InputRole::StdinDash | InputRole::StdinStreamAlias)
    }
    #[cfg(windows)]
    {
        matches!(role, InputRole::StdinDash)
    }
}

/// Collect up to `max_entries` check entries whose total retained path/display
/// bytes stay strictly within `max_batch_bytes`. Returns `Ok(true)` when EOF
/// was reached AND `pending` is empty.
pub(crate) fn collect_check_batch(
    reader: &mut impl BufRead,
    raw_line: &mut Vec<u8>,
    pending: &mut Option<CheckRecord<ParsedCheckLine>>,
    entries: &mut Vec<CheckRecord<BatchFile>>,
    batch_paths: &mut Vec<PathBuf>,
    max_entries: usize,
    max_batch_bytes: usize,
    max_line_bytes: usize,
    stdin_ctx: &StdinContext,
    is_the_checkfile: &impl Fn(&Path) -> bool,
) -> io::Result<bool> {
    entries.clear();
    batch_paths.clear();
    let mut retained_bytes: usize = 0;
    while entries.len() < max_entries {
        let rec = match pending.take() {
            Some(r) => r,
            None => {
                let Some(line_res) = read_check_line_bounded(reader, raw_line, max_line_bytes)? else {
                    return Ok(true);
                };
                match line_res.and_then(parse_check_line) {
                    Err(e) => CheckRecord::ParseErr(e),
                    Ok(parsed) if is_the_checkfile(&parsed.file_path) => CheckRecord::Own(parsed),
                    Ok(parsed) if is_stdin_role(stdin_ctx.classify(&parsed.file_path)) => CheckRecord::Stdin(parsed),
                    Ok(parsed) => CheckRecord::File(parsed),
                }
            }
        };
        let is_stdin_rec = matches!(rec, CheckRecord::Stdin(_));
        if is_stdin_rec && !entries.is_empty() {
            *pending = Some(rec);
            return Ok(false);
        }
        let rec_bytes = rec.retained_bytes();
        if !entries.is_empty() && retained_bytes.saturating_add(rec_bytes) > max_batch_bytes {
            *pending = Some(rec);
            return Ok(false);
        }
        retained_bytes = retained_bytes.saturating_add(rec_bytes);
        entries.push(rec.map_file(|parsed| {
            let batch_idx = batch_paths.len();
            batch_paths.push(parsed.file_path);
            BatchFile { escaped_display: parsed.escaped_display, expected_hash: parsed.expected_hash, batch_idx }
        }));
        if is_stdin_rec {
            return Ok(false);
        }
    }
    Ok(false)
}

enum CheckfileSource {
    File(File),
    Stdin(file_end::RawStdin),
}

struct CheckfileReader {
    source: CheckfileSource,
    #[cfg(target_os = "macos")]
    offset: Option<u64>,
}

impl Read for CheckfileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "macos")]
        if let Some(ref mut offset) = self.offset {
            use std::os::fd::AsFd;
            let fd = match &self.source {
                CheckfileSource::File(f) => f.as_fd(),
                CheckfileSource::Stdin(s) => s.as_fd(),
            };
            return file_end::pread_at(fd, offset, buf);
        }
        match &mut self.source {
            CheckfileSource::File(f) => f.read(buf),
            CheckfileSource::Stdin(s) => s.read(buf),
        }
    }
}

pub(crate) fn check_one_checkfile(path: &Path, args: &Args, stdin_ctx: &StdinContext, files_failed: &mut u64, out: &mut OutBuf) -> err::Result<()> {
    #[cfg(target_os = "macos")]
    use std::os::fd::AsFd;
    const CHECK_CHUNK: usize = 4096;

    let own: Option<StreamId>;
    let checkfile_is_stdin;
    let role = stdin_ctx.classify(path);
    let reader: CheckfileReader = if is_stdin_role(role) {
        checkfile_is_stdin = true;
        let stdin_reader = file_end::RawStdin::new();
        #[cfg(unix)]
        let meta = file_end::validate_byte_stream_fd(0)?;
        #[cfg(windows)]
        let meta = file_end::validate_stdin_handle()?;
        own = (meta.kind == file_end::FileKind::Stream).then_some(meta.id);
        #[cfg(target_os = "macos")]
        let offset = if role == InputRole::StdinDash && meta.kind == file_end::FileKind::Regular {
            Some(file_end::current_fd_offset(stdin_reader.as_fd())?)
        } else {
            None
        };
        CheckfileReader {
            source: CheckfileSource::Stdin(stdin_reader),
            #[cfg(target_os = "macos")]
            offset,
        }
    } else {
        #[cfg(unix)]
        let (file, meta) = {
            use std::os::fd::AsRawFd;
            let file = file_end::open_with_ring_eviction(|| File::open(path))?;
            let meta = file_end::validate_byte_stream_fd(file.as_raw_fd())?;
            (file, meta)
        };
        #[cfg(windows)]
        let (file, meta) = {
            let file = file_end::open_with_ring_eviction(|| file_end::open_win_read(path))?;
            let meta = file_end::validate_file_handle(&file)?;
            (file, meta)
        };
        own = (meta.kind == file_end::FileKind::Stream).then_some(meta.id);
        checkfile_is_stdin = own.is_some() && own == stdin_ctx.stdin_stream_id();
        #[cfg(target_os = "macos")]
        let offset = if meta.kind == file_end::FileKind::Regular { Some(0) } else { None };
        CheckfileReader {
            source: CheckfileSource::File(file),
            #[cfg(target_os = "macos")]
            offset,
        }
    };
    let check_buf_cap = min_packet_read_len().max(64 * 1024);
    let mut bufreader = io::BufReader::with_capacity(check_buf_cap, reader);

    let is_the_checkfile = |entry: &Path| {
        if is_stdin_role(stdin_ctx.classify(entry)) {
            return checkfile_is_stdin;
        }
        if own.is_some_and(|own| file_end::path_matches_stream(entry, own)) {
            return true;
        }
        false
    };

    let mut raw_line = Vec::new();
    let mut pending = None;
    let mut entries = Vec::new();
    let mut batch_paths = Vec::new();
    let mut eof = false;
    let mut saw_line = false;

    let batch_limit = if out.is_line_flushed() { 1 } else { CHECK_CHUNK };

    let loop_res: err::Result<()> = (|| {
        while !eof {
            eof = collect_check_batch(
                &mut bufreader,
                &mut raw_line,
                &mut pending,
                &mut entries,
                &mut batch_paths,
                batch_limit,
                MAX_CHECK_BATCH_BYTES,
                MAX_CHECK_LINE_BYTES,
                stdin_ctx,
                &is_the_checkfile,
            )?;
            if entries.is_empty() {
                break;
            }
            saw_line = true;

            let mut next_entry = 0usize;
            let mut stdout_err: Option<err::Error> = None;
            let drain_non_files = |next_entry: &mut usize, stdout_err: &mut Option<err::Error>, out: &mut OutBuf, files_failed: &mut u64| -> bool {
                while *next_entry < entries.len() && !matches!(entries[*next_entry], CheckRecord::File(_)) {
                    let res = match &entries[*next_entry] {
                        CheckRecord::ParseErr(e) => {
                            let _ = out.flush();
                            crate::eprint_line(format_args!("{NAME}: {e}"));
                            Ok(false)
                        }
                        CheckRecord::Own(parsed) => {
                            let what = if checkfile_is_stdin { "standard input is the checkfile; it" } else { "this checkfile is a stream, and" };
                            emit_checked_result(
                                parsed.display_str(),
                                parsed.expected_hash,
                                Err(format_err!("{what} cannot also be a file to check")),
                                args,
                                out,
                            )
                        }
                        CheckRecord::Stdin(parsed) => {
                            let res = hash_path_hash(args, &parsed.file_path, stdin_ctx, own);
                            emit_checked_result(parsed.display_str(), parsed.expected_hash, res, args, out)
                        }
                        CheckRecord::File(_) => unreachable!("loop condition excludes File"),
                    };
                    *next_entry += 1;
                    match res {
                        Ok(ok) => {
                            if !ok {
                                *files_failed = files_failed.saturating_add(1);
                            }
                        }
                        Err(e) => {
                            *stdout_err = Some(e);
                            return false;
                        }
                    }
                }
                true
            };

            // Emit any leading non-file records (or a lone stdin batch) immediately
            // before launching parallel workers, and stream each file verdict right
            // inside `on_ordered` so a closed stdout cancels remaining work at once.
            if drain_non_files(&mut next_entry, &mut stdout_err, out, files_failed) && !batch_paths.is_empty() {
                hash_paths_32(args, &batch_paths, stdin_ctx, own, &mut |idx, res| {
                    if !drain_non_files(&mut next_entry, &mut stdout_err, out, files_failed) {
                        return false;
                    }
                    let CheckRecord::File(BatchFile { escaped_display, expected_hash, batch_idx }) = &entries[next_entry] else {
                        unreachable!("every batch path has a matching CheckRecord::File entry");
                    };
                    assert_eq!(*batch_idx, idx, "check batch path index must match ordered delivery");
                    let display = escaped_display.as_deref().unwrap_or_else(|| batch_paths[idx].to_str().expect("checkfile paths are valid UTF-8"));
                    next_entry += 1;
                    match emit_checked_result(display, *expected_hash, res, args, out) {
                        Ok(ok) => {
                            if !ok {
                                *files_failed = files_failed.saturating_add(1);
                            }
                            true
                        }
                        Err(e) => {
                            stdout_err = Some(e);
                            false
                        }
                    }
                });
            }
            if stdout_err.is_none() {
                let _ = drain_non_files(&mut next_entry, &mut stdout_err, out, files_failed);
            }
            if let Some(e) = stdout_err {
                return Err(e);
            }
            assert_eq!(next_entry, entries.len(), "every check entry emitted");
            entries.clear();
        }
        Ok(())
    })();
    #[cfg(target_os = "macos")]
    let seek_res = {
        let buffered = bufreader.buffer().len() as u64;
        if let CheckfileReader { source: CheckfileSource::Stdin(stdin), offset: Some(offset) } = bufreader.into_inner() {
            file_end::set_fd_offset(stdin.as_fd(), offset.saturating_sub(buffered))
        } else {
            Ok(())
        }
    };
    loop_res?;
    #[cfg(target_os = "macos")]
    seek_res?;
    ensure!(saw_line, "no checksum entries");
    Ok(())
}
