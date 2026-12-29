//! Special-purpose command-line parser for `b3sum`.
//!
//! Replaces `clap` and its ~28 transitive crates (including all proc-macros)
//! while preserving every flag, short option, conflict, requirement, `--`
//! separator, non-UTF-8 path, `--help`, and `--version`.

use crate::{bail, err, format_err};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub(crate) const HELP_TEXT: &str = "\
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
";

/// Validated cryptographic mode chosen at the CLI boundary.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyMode {
    Plain,
    Keyed,
    DeriveKey(String),
}

/// Validated text line format for digest output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextFormat {
    DigestOnly,
    Gnu,
    Bsd,
}

/// Validated output format for `Command::Hash`; makes contradictory `--raw --tag`
/// unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Raw,
    Text(TextFormat),
}

/// Validated mutually-exclusive CLI subcommand and its mode-specific options.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Hash { length: u64, seek: u64, format: OutputFormat },
    Check { quiet: bool },
    Outboard { dir: PathBuf, format: TextFormat },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedArgs {
    /// Non-empty normalized operand list (defaults to `["-"]` when omitted).
    pub(crate) files: Vec<PathBuf>,
    pub(crate) key_mode: KeyMode,
    pub(crate) command: Command,
    pub(crate) num_threads: Option<std::num::NonZeroUsize>,
    pub(crate) no_mmap: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParseOutcome {
    Parsed(ParsedArgs),
    Help,
    Version,
}

fn require_utf8(flag: &str, val: &OsStr) -> err::Result<String> {
    val.to_str().map(str::to_owned).ok_or_else(|| format_err!("invalid UTF-8 for '{flag}'"))
}

fn parse_u64(flag: &str, val: &OsStr) -> err::Result<u64> {
    let s = require_utf8(flag, val)?;
    s.parse::<u64>().map_err(|e| format_err!("invalid value '{s}' for '{flag}': {e}"))
}

fn parse_nonzero_usize(flag: &str, val: &OsStr) -> err::Result<std::num::NonZeroUsize> {
    let s = require_utf8(flag, val)?;
    s.parse::<std::num::NonZeroUsize>().map_err(|e| format_err!("invalid value '{s}' for '{flag}': {e}"))
}

#[cfg(unix)]
fn split_long_eq(arg: &OsStr) -> Option<(String, OsString)> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = arg.as_bytes();
    let eq = bytes.iter().position(|&b| b == b'=')?;
    let name = std::str::from_utf8(&bytes[..eq]).ok()?.to_owned();
    let val = OsString::from_vec(bytes[eq + 1..].to_vec());
    Some((name, val))
}

#[cfg(windows)]
fn split_long_eq(arg: &OsStr) -> Option<(String, OsString)> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = arg.encode_wide().collect();
    let weq = wide.iter().position(|&u| u == u16::from(b'='))?;
    let name = String::from_utf16(&wide[..weq]).ok()?;
    let val = OsString::from_wide(&wide[weq + 1..]);
    Some((name, val))
}

fn reject_conflicts(flag: &str, conflicts: &[(bool, &str)]) -> err::Result<()> {
    for &(present, other) in conflicts {
        if present {
            bail!("the argument '{flag}' cannot be used with '{other}'");
        }
    }
    Ok(())
}

fn reject_duplicate(flag: &str, seen: bool) -> err::Result<()> {
    if seen { bail!("the argument '{flag}' cannot be used multiple times") } else { Ok(()) }
}

/// Option-shaped tokens (`--` or `-...` longer than 1 byte) are rejected as
/// separate option values, so a missing value before another flag (like
/// `--derive-key --check sums`) fails with exit 2 instead of silently eating
/// `--check`. Inline `--opt=-val` and bare `-` stay accepted.
fn is_option_like(val: &OsStr) -> bool {
    let bytes = val.as_encoded_bytes();
    bytes.len() > 1 && bytes[0] == b'-'
}

fn push_positional(file: &mut Vec<PathBuf>, arg: OsString, expand_glob: bool) -> err::Result<()> {
    if arg.is_empty() {
        bail!("a value is required for '[FILE]...' but an empty path was supplied");
    }
    if expand_glob {
        let matches = crate::win_glob::expand_single_glob(&arg)?;
        if !matches.is_empty() {
            file.extend(matches);
            return Ok(());
        }
    }
    file.push(PathBuf::from(arg));
    Ok(())
}

/// Shared value consumer for both `--long` options and short `-l`.
fn take_flag_val(flag: &str, inline: Option<OsString>, it: &mut dyn Iterator<Item = (OsString, bool)>) -> err::Result<OsString> {
    match inline {
        Some(v) => Ok(v),
        None => {
            let (v, _) = it.next().ok_or_else(|| format_err!("a value is required for '{flag}' but none was supplied"))?;
            if is_option_like(&v) {
                bail!("a value is required for '{flag}' but none was supplied (found '{}')", v.to_string_lossy());
            }
            Ok(v)
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn parse_from<I, T>(iter: I) -> err::Result<ParseOutcome>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    parse_from_with_globs(iter.into_iter().map(|a| (a.into(), false)))
}

pub(crate) fn parse_from_with_globs<I>(iter: I) -> err::Result<ParseOutcome>
where
    I: IntoIterator<Item = (OsString, bool)>,
{
    let mut it = iter.into_iter();
    let _prog = it.next();

    let mut file: Vec<PathBuf> = Vec::new();
    let mut keyed = false;
    let mut derive_key: Option<String> = None;
    let mut length: Option<u64> = None;
    let mut seek: Option<u64> = None;
    let mut num_threads: Option<std::num::NonZeroUsize> = None;
    let mut no_mmap = false;
    let mut no_names = false;
    let mut raw = false;
    let mut tag = false;
    let mut check = false;
    let mut quiet = false;
    let mut outboard: Option<PathBuf> = None;

    let mut after_double_dash = false;

    while let Some((arg, has_unquoted_glob)) = it.next() {
        if after_double_dash {
            push_positional(&mut file, arg, has_unquoted_glob)?;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg == "-" {
            file.push(PathBuf::from(arg));
            continue;
        }

        // Check for `--long` or `--long=VAL` (supports non-UTF-8 VAL on Unix, e.g. `--outboard=<bytes>`).
        let is_long = arg.as_encoded_bytes().starts_with(b"--");
        if is_long {
            let (name, inline_val) = if let Some((n, v)) = split_long_eq(&arg) {
                (n, Some(v))
            } else {
                let s = arg.to_str().ok_or_else(|| format_err!("unexpected argument '{}'", arg.to_string_lossy()))?;
                (s.to_owned(), None)
            };

            let reject_val =
                |flag: &str, inline: &Option<OsString>| -> err::Result<()> { if inline.is_some() { bail!("unexpected value for '{flag}'") } else { Ok(()) } };
            let set_flag = |flag: &str, inline: &Option<OsString>, seen: &mut bool| -> err::Result<()> {
                reject_val(flag, inline)?;
                reject_duplicate(flag, *seen)?;
                *seen = true;
                Ok(())
            };
            let mut take_once = |flag: &str, already: bool, inline: Option<OsString>| -> err::Result<OsString> {
                reject_duplicate(flag, already)?;
                take_flag_val(flag, inline, &mut it)
            };

            match name.as_str() {
                "--help" => {
                    reject_val("--help", &inline_val)?;
                    return Ok(ParseOutcome::Help);
                }
                "--version" => {
                    reject_val("--version", &inline_val)?;
                    return Ok(ParseOutcome::Version);
                }
                "--keyed" => set_flag("--keyed", &inline_val, &mut keyed)?,
                "--no-mmap" => set_flag("--no-mmap", &inline_val, &mut no_mmap)?,
                "--no-names" => set_flag("--no-names", &inline_val, &mut no_names)?,
                "--raw" => set_flag("--raw", &inline_val, &mut raw)?,
                "--tag" => set_flag("--tag", &inline_val, &mut tag)?,
                "--check" => set_flag("--check", &inline_val, &mut check)?,
                "--quiet" => set_flag("--quiet", &inline_val, &mut quiet)?,
                "--derive-key" => {
                    let v = take_once("--derive-key", derive_key.is_some(), inline_val)?;
                    derive_key = Some(require_utf8("--derive-key", &v)?);
                }
                "--length" => {
                    let v = take_once("--length", length.is_some(), inline_val)?;
                    length = Some(parse_u64("--length", &v)?);
                }
                "--seek" => {
                    let v = take_once("--seek", seek.is_some(), inline_val)?;
                    seek = Some(parse_u64("--seek", &v)?);
                }
                "--num-threads" => {
                    let v = take_once("--num-threads", num_threads.is_some(), inline_val)?;
                    num_threads = Some(parse_nonzero_usize("--num-threads", &v)?);
                }
                "--outboard" => {
                    let v = take_once("--outboard", outboard.is_some(), inline_val)?;
                    if v.is_empty() {
                        bail!("a value is required for '--outboard <DIR>' but none was supplied");
                    }
                    outboard = Some(PathBuf::from(v));
                }
                other => bail!("unexpected argument '{other}' found"),
            }
            continue;
        }

        // Short options: `-c`, `-h`, `-V`, `-l <LEN>`, `-l<LEN>`, `-l=<LEN>`, and clusters like `-ch`.
        let is_short = arg.as_encoded_bytes().starts_with(b"-");
        if is_short {
            let s = arg.to_str().ok_or_else(|| format_err!("unexpected argument '{}'", arg.to_string_lossy()))?;
            let mut chars = s[1..].char_indices();
            while let Some((idx, ch)) = chars.next() {
                match ch {
                    'h' => return Ok(ParseOutcome::Help),
                    'V' => return Ok(ParseOutcome::Version),
                    'c' => {
                        reject_duplicate("--check", check)?;
                        check = true;
                    }
                    'l' => {
                        reject_duplicate("--length", length.is_some())?;
                        let rest = &s[1 + idx + ch.len_utf8()..];
                        let inline = if !rest.is_empty() { Some(OsString::from(rest.strip_prefix('=').unwrap_or(rest))) } else { None };
                        let val_os = take_flag_val("--length <LEN>", inline, &mut it)?;
                        length = Some(parse_u64("--length", &val_os)?);
                        break;
                    }
                    other => bail!("unexpected argument '-{other}' found"),
                }
            }
            continue;
        }

        push_positional(&mut file, arg, has_unquoted_glob)?;
    }

    // Requirements and conflicts (plus rejecting contradictory `--raw --tag`, #465).
    if keyed && file.is_empty() {
        bail!("the following required arguments were not provided:\n  <FILE>...");
    }
    if derive_key.is_some() {
        reject_conflicts("--derive-key <CONTEXT>", &[(keyed, "--keyed")])?;
    }
    if raw {
        reject_conflicts("--raw", &[(tag, "--tag")])?;
    }
    if check {
        reject_conflicts(
            "--check",
            &[
                (derive_key.is_some(), "--derive-key <CONTEXT>"),
                (keyed, "--keyed"),
                (length.is_some(), "--length <LEN>"),
                (raw, "--raw"),
                (tag, "--tag"),
                (no_names, "--no-names"),
                (seek.is_some(), "--seek <SEEK>"),
                (outboard.is_some(), "--outboard <DIR>"),
            ],
        )?;
    }
    if quiet && !check {
        bail!("the following required arguments were not provided:\n  --check");
    }
    if outboard.is_some() {
        reject_conflicts(
            "--outboard <DIR>",
            &[(derive_key.is_some(), "--derive-key <CONTEXT>"), (length.is_some(), "--length <LEN>"), (raw, "--raw"), (seek.is_some(), "--seek <SEEK>")],
        )?;
    }

    let files = if file.is_empty() { vec![PathBuf::from("-")] } else { file };
    let key_mode = if keyed {
        KeyMode::Keyed
    } else if let Some(ctx) = derive_key {
        KeyMode::DeriveKey(ctx)
    } else {
        KeyMode::Plain
    };
    let text_format = if no_names {
        TextFormat::DigestOnly
    } else if tag {
        TextFormat::Bsd
    } else {
        TextFormat::Gnu
    };
    let command = if check {
        Command::Check { quiet }
    } else if let Some(dir) = outboard {
        Command::Outboard { dir, format: text_format }
    } else {
        let format = if raw { OutputFormat::Raw } else { OutputFormat::Text(text_format) };
        Command::Hash { length: length.unwrap_or(blake3::OUT_LEN as u64), seek: seek.unwrap_or(0), format }
    };

    Ok(ParseOutcome::Parsed(ParsedArgs { files, key_mode, command, num_threads, no_mmap }))
}

#[cfg(test)]
mod tests {
    use super::HELP_TEXT;

    #[test]
    fn help_text_matches_readme() {
        let readme = include_str!("../README.md");
        let fenced = format!("```\n{HELP_TEXT}```");
        assert!(readme.contains(&fenced), "HELP_TEXT in src/args.rs drifted from the Usage block in README.md");
    }
}
