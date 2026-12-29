//! Buffered binary/text stdout writer and terminal-safe path/digest formatting.

use crate::args::{OutputFormat, TextFormat};
#[cfg(windows)]
use crate::file_end;
use crate::{Args, err};
use std::cmp;
use std::io;
use std::path::Path;

/// Buffered writer over stdout: flushes each completed text line immediately
/// when stdout is a terminal, and buffers up to 32 KiB when redirected to a
/// pipe or file so multi-file runs make one `write` syscall per 32 KiB while
/// still hitting `SIGPIPE` on closed pipes (`test_reader_gone`). Tracks
/// partial writes and poisons itself on fatal errors so already-delivered
/// prefixes are never duplicated on later flushes.
pub(crate) struct OutBuf {
    buf: Vec<u8>,
    poisoned: bool,
    flush_each_line: bool,
    wrote_any: bool,
}

const OUT_BUF_CAP: usize = 32 * 1024;

impl OutBuf {
    pub(crate) fn new() -> Self {
        use std::io::IsTerminal as _;
        Self { buf: Vec::with_capacity(OUT_BUF_CAP), poisoned: false, flush_each_line: io::stdout().is_terminal(), wrote_any: false }
    }

    #[inline]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn wrote_any(&self) -> bool {
        self.wrote_any
    }

    #[inline]
    pub(crate) fn is_line_flushed(&self) -> bool {
        self.flush_each_line
    }

    #[inline]
    pub(crate) fn finish_line(&mut self) -> io::Result<()> {
        if self.flush_each_line {
            self.flush()?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[inline]
    fn check_poison(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdout previously failed"));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.check_poison()?;
        if self.buf.len() + bytes.len() > OUT_BUF_CAP {
            self.flush()?;
            if bytes.len() >= OUT_BUF_CAP {
                let (written, res) = write_all_stdout(bytes);
                if written > 0 {
                    self.wrote_any = true;
                }
                if res.is_err() {
                    self.poisoned = true;
                }
                return res;
            }
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.check_poison()?;
        if !self.buf.is_empty() {
            let (written, res) = write_all_stdout(&self.buf);
            if written > 0 {
                self.wrote_any = true;
            }
            self.buf.clear();
            if let Err(e) = res {
                self.poisoned = true;
                return Err(e);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn new_buffered_for_test() -> Self {
        Self { buf: Vec::with_capacity(OUT_BUF_CAP), poisoned: false, flush_each_line: false, wrote_any: false }
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[cfg(test)]
    pub(crate) fn set_line_flushed_for_test(&mut self, on: bool) {
        self.flush_each_line = on;
    }
}

/// Write `bytes` using `write_once`, advancing past short writes, retrying
/// `Interrupted`, and reporting `WriteZero` if `write_once` returns `Ok(0)`.
/// Returns `(bytes_written, result)` so callers never re-emit written prefixes.
pub(crate) fn write_all_with(mut bytes: &[u8], mut write_once: impl FnMut(&[u8]) -> io::Result<usize>) -> (usize, io::Result<()>) {
    let mut written = 0usize;
    while !bytes.is_empty() {
        match write_once(bytes) {
            Ok(0) => {
                return (written, Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write whole buffer to stdout")));
            }
            Ok(n) => {
                let n = n.min(bytes.len());
                written += n;
                bytes = &bytes[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return (written, Err(e)),
        }
    }
    (written, Ok(()))
}

#[cfg(unix)]
pub(crate) fn write_all_stdout(bytes: &[u8]) -> (usize, io::Result<()>) {
    write_all_with(bytes, |chunk| {
        // Sound: a write of `chunk`, a slice held here, to standard output.
        let rc = unsafe { libc::write(1, chunk.as_ptr().cast(), chunk.len()) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc as usize) }
    })
}

#[cfg(windows)]
pub(crate) fn write_all_stdout(bytes: &[u8]) -> (usize, io::Result<()>) {
    write_all_with(bytes, file_end::write_stdout_once)
}

#[inline]
pub(crate) fn encode_hex_stack(src: &[u8], dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[2 * i] = HEX[(b >> 4) as usize];
        dst[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
}

pub(crate) struct FilepathString<'a> {
    pub(crate) filepath_string: std::borrow::Cow<'a, str>,
    pub(crate) is_escaped: bool,
}

/// Returns true for characters that can inject terminal control sequences,
/// forge lines, or spoof displayed text (Trojan Source): ASCII C0 controls
/// (`U+0000..=U+001F`), DEL (`U+007F`), Unicode C1 controls (`U+0080..=U+009F`,
/// including 8-bit CSI `U+009B`), and bidirectional formatting overrides/isolates.
pub(crate) fn is_terminal_hazard(ch: char) -> bool {
    let cp = u32::from(ch);
    cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp) || matches!(cp, 0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
}

/// Escape terminal hazards (and `\` when `escape_backslash` is true) so hostile
/// filenames, checkfile entries, or OS diagnostics can never emit raw control
/// sequences or bidirectional overrides to stdout or stderr. Zero-allocation on
/// plain printable UTF-8 strings.
pub(crate) fn escape_terminal_text(raw: &str, escape_backslash: bool) -> std::borrow::Cow<'_, str> {
    let needs_escape =
        raw.bytes().any(|b| b < 0x20 || b == 0x7f || (escape_backslash && b == b'\\')) || (!raw.is_ascii() && raw.chars().any(is_terminal_hazard));
    if !needs_escape {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut escaped = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' if escape_backslash => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if is_terminal_hazard(c) => {
                use core::fmt::Write as _;
                let cp = u32::from(c);
                if cp <= 0x7f {
                    let _ = write!(escaped, "\\x{cp:02x}");
                } else {
                    let _ = write!(escaped, "\\u{{{cp:04x}}}");
                }
            }
            c => escaped.push(c),
        }
    }
    std::borrow::Cow::Owned(escaped)
}

pub(crate) fn filepath_to_string(filepath: &Path) -> FilepathString<'_> {
    let unicode_cow = filepath.to_string_lossy();
    // On Windows, normalize directory backslashes to `/` matching official
    // `b3sum`: keeps common Windows checkfiles readable and cross-platform
    // portable, and pairs with forbidding `\` in Windows `--check` paths.
    #[cfg(windows)]
    let unicode_cow: std::borrow::Cow<'_, str> = if unicode_cow.contains('\\') { std::borrow::Cow::Owned(unicode_cow.replace('\\', "/")) } else { unicode_cow };
    match escape_terminal_text(&unicode_cow, true) {
        std::borrow::Cow::Borrowed(_) => FilepathString { filepath_string: unicode_cow, is_escaped: false },
        std::borrow::Cow::Owned(escaped) => FilepathString { filepath_string: std::borrow::Cow::Owned(escaped), is_escaped: true },
    }
}

/// Escape control and bidirectional characters in stderr diagnostic text so
/// hostile filenames or OS error messages cannot forge log lines or inject
/// terminal control sequences.
pub(crate) fn sanitize_diag_str(s: &str) -> std::borrow::Cow<'_, str> {
    escape_terminal_text(s, false)
}

/// Escape control and bidirectional characters in stderr diagnostic paths so a
/// hostile filename cannot forge additional log lines or inject terminal
/// control sequences.
pub(crate) fn sanitize_diag_path(path: &Path) -> std::borrow::Cow<'_, str> {
    let lossy = path.to_string_lossy();
    match escape_terminal_text(&lossy, false) {
        std::borrow::Cow::Borrowed(_) => lossy,
        std::borrow::Cow::Owned(s) => std::borrow::Cow::Owned(s),
    }
}

fn write_hash_text(hash: &blake3::Hash, args: &Args, out: &mut OutBuf) -> err::Result<()> {
    let take = usize::try_from(args.len()).expect("standard 32-byte mode len <= 32");
    let mut hex_buf = [0u8; 2 * blake3::OUT_LEN];
    encode_hex_stack(&hash.as_bytes()[..take], &mut hex_buf[..2 * take]);
    out.write_bytes(&hex_buf[..2 * take])?;
    Ok(())
}

/// Shared GNU/BSD checkfile line formatter accepting any digest-writing
/// callback (`write_hash_text` or `write_hex_output`), preserving the zero-
/// allocation path for plain UTF-8 names.
fn write_formatted_line(path: &Path, format: TextFormat, out: &mut OutBuf, write_digest: impl FnOnce(&mut OutBuf) -> err::Result<()>) -> err::Result<()> {
    if format == TextFormat::DigestOnly {
        write_digest(out)?;
    } else {
        let FilepathString { filepath_string, is_escaped } = filepath_to_string(path);
        if is_escaped {
            out.write_bytes(b"\\")?;
        }
        if format == TextFormat::Bsd {
            out.write_bytes(b"BLAKE3 (")?;
            out.write_bytes(filepath_string.as_bytes())?;
            out.write_bytes(b") = ")?;
            write_digest(out)?;
        } else {
            write_digest(out)?;
            out.write_bytes(b"  ")?;
            out.write_bytes(filepath_string.as_bytes())?;
        }
    }
    out.write_bytes(b"\n")?;
    out.finish_line()?;
    Ok(())
}

pub(crate) fn print_hash_output(hash: blake3::Hash, path: &Path, args: &Args, out: &mut OutBuf) -> err::Result<()> {
    let take = usize::try_from(args.len()).expect("standard 32-byte mode len <= 32");
    match args.output_format() {
        OutputFormat::Raw => out.write_bytes(&hash.as_bytes()[..take]).map_err(Into::into),
        OutputFormat::Text(format) => write_formatted_line(path, format, out, |out| write_hash_text(&hash, args, out)),
    }
}

fn for_each_output_block<const N: usize>(mut output: blake3::OutputReader, mut len: u64, mut emit: impl FnMut(&[u8]) -> io::Result<()>) -> err::Result<()> {
    let mut block = [0u8; N];
    while len > 0 {
        let take_bytes = usize::try_from(cmp::min(len, N as u64)).expect("bounded by N");
        output.fill(&mut block[..take_bytes]);
        emit(&block[..take_bytes])?;
        len -= take_bytes as u64;
    }
    Ok(())
}

fn write_hex_output(output: blake3::OutputReader, args: &Args, out: &mut OutBuf) -> err::Result<()> {
    let mut hex_buf = [0u8; 2 * blake3::BLOCK_LEN];
    for_each_output_block::<{ blake3::BLOCK_LEN }>(output, args.len(), |chunk| {
        encode_hex_stack(chunk, &mut hex_buf[..2 * chunk.len()]);
        out.write_bytes(&hex_buf[..2 * chunk.len()])
    })
}

fn write_raw_output(output: blake3::OutputReader, args: &Args, out: &mut OutBuf) -> err::Result<()> {
    for_each_output_block::<4096>(output, args.len(), |chunk| out.write_bytes(chunk))
}

pub(crate) fn print_output(output: blake3::OutputReader, path: &Path, args: &Args, out: &mut OutBuf) -> err::Result<()> {
    match args.output_format() {
        OutputFormat::Raw => write_raw_output(output, args, out),
        OutputFormat::Text(format) => write_formatted_line(path, format, out, |out| write_hex_output(output, args, out)),
    }
}
