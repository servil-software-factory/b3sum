//! Owned, zero-dependency Windows command-line wildcard (`*` / `?`) expansion.
//!
//! Design invariants (preventing option-grammar drift and glob-to-flag injection):
//! - Option parsing happens **once** in `crate::args::parse_from_with_globs`;
//!   this module never parses or classifies CLI flags.
//! - On Windows, `tagged_args_os()` cross-checks its `GetCommandLineW()` quote
//!   scan 1-to-1 against `std::env::args_os()`. Only when every token agrees
//!   identically with Windows's own CRT `argv` tokenization is a token tagged
//!   `has_unquoted_glob = true`; on any divergence, it falls back safely to
//!   `std::env::args_os()` with no glob expansion.
//! - `args::push_positional` expands tagged positional filename operands **in
//!   place**, preserving exact operand order and making glob-to-flag injection
//!   structurally impossible (a matched file named `--check` or `-l` enters
//!   `ParsedArgs.files` directly after option parsing).
//! - Wildcard matching operates directly on UTF-16 code units (`&[u16]`) so
//!   NTFS filenames with unpaired UTF-16 surrogates round-trip losslessly.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// One parsed Windows command-line token along with whether it contained any
/// unquoted wildcard character (`*` or `?`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WinToken {
    pub(crate) value: OsString,
    pub(crate) has_unquoted_glob: bool,
}

/// Parse a raw Windows UTF-16 command line (`GetCommandLineW()`) using Win32
/// CRT quoting rules while tracking whether each token contained an unquoted
/// `*` or `?`. At runtime, `tagged_args_os()` verifies 1-to-1 equality with
/// `std::env::args_os()` before trusting any glob tag.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_win_cmdline_utf16(cmd: &[u16]) -> Vec<WinToken> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let n = cmd.len();

    // Arg 0 (program name): quote-delimited scan per Win32 argv[0] rules.
    while i < n && is_ws(cmd[i]) {
        i += 1;
    }
    if i < n {
        let mut arg0 = Vec::new();
        let mut in_quotes = false;
        while i < n {
            let c = cmd[i];
            if c == u16::from(b'"') {
                in_quotes = !in_quotes;
                i += 1;
            } else if !in_quotes && is_ws(c) {
                break;
            } else {
                arg0.push(c);
                i += 1;
            }
        }
        tokens.push(WinToken { value: utf16_to_os(&arg0), has_unquoted_glob: false });
    }

    // Subsequent arguments: Win32 `\` + `"` escaping rules.
    while i < n {
        while i < n && is_ws(cmd[i]) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut cur = Vec::new();
        let mut in_quotes = false;
        let mut has_unquoted_glob = false;
        while i < n {
            let c = cmd[i];
            if !in_quotes && is_ws(c) {
                break;
            }
            if c == u16::from(b'\\') {
                let mut slashes = 0usize;
                while i < n && cmd[i] == u16::from(b'\\') {
                    slashes += 1;
                    i += 1;
                }
                if i < n && cmd[i] == u16::from(b'"') {
                    for _ in 0..(slashes / 2) {
                        cur.push(u16::from(b'\\'));
                    }
                    if slashes % 2 == 1 {
                        cur.push(u16::from(b'"'));
                        i += 1;
                    }
                } else {
                    for _ in 0..slashes {
                        cur.push(u16::from(b'\\'));
                    }
                }
            } else if c == u16::from(b'"') {
                if in_quotes && i + 1 < n && cmd[i + 1] == u16::from(b'"') {
                    cur.push(u16::from(b'"'));
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                }
            } else {
                if !in_quotes && (c == u16::from(b'*') || c == u16::from(b'?')) {
                    has_unquoted_glob = true;
                }
                cur.push(c);
                i += 1;
            }
        }
        tokens.push(WinToken { value: utf16_to_os(&cur), has_unquoted_glob });
    }

    tokens
}

#[cfg_attr(not(windows), allow(dead_code))]
#[inline]
fn is_ws(c: u16) -> bool {
    c == u16::from(b' ') || c == u16::from(b'\t')
}

#[inline]
fn fold_ascii_u16(u: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&u) { u + 32 } else { u }
}

#[cfg(windows)]
fn os_to_utf16(s: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().collect()
}

#[cfg(not(windows))]
fn os_to_utf16(s: &OsStr) -> Vec<u16> {
    s.to_string_lossy().encode_utf16().collect()
}

#[cfg(windows)]
fn utf16_to_os(units: &[u16]) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(units)
}

#[cfg(not(windows))]
fn utf16_to_os(units: &[u16]) -> OsString {
    OsString::from(String::from_utf16_lossy(units))
}

/// Linear-time wildcard matcher over UTF-16 code units (`*` and `?`,
/// ASCII case-folded, lossless on unpaired UTF-16 surrogates).
pub(crate) fn wildcard_match_u16(pattern: &[u16], text: &[u16]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == u16::from(b'?') || fold_ascii_u16(pattern[pi]) == fold_ascii_u16(text[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == u16::from(b'*') {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == u16::from(b'*') {
        pi += 1;
    }
    pi == pattern.len()
}

/// Expand a single-directory-level wildcard pattern (`*.bin`, `dir\*.txt`,
/// `dir/a?c.dat`) directly over UTF-16 code units against the filesystem.
/// Returns matching `PathBuf`s sorted deterministically, or empty if the
/// directory does not exist / cannot be opened or no matches exist (caller
/// keeps the original literal pattern). Propagates mid-iteration `read_dir`
/// entry I/O errors fail-closed instead of silently hashing a partial subset.
pub(crate) fn expand_single_glob(pattern: &OsStr) -> std::io::Result<Vec<PathBuf>> {
    let units = os_to_utf16(pattern);
    let sep_pos = units.iter().rposition(|&u| u == u16::from(b'\\') || u == u16::from(b'/'));
    let (dir_units, file_pat) = match sep_pos {
        Some(idx) => (&units[..=idx], &units[idx + 1..]),
        None => (&[][..], &units[..]),
    };
    let has_dir_glob = dir_units.iter().any(|&u| u == u16::from(b'*') || u == u16::from(b'?'));
    if file_pat.is_empty() || has_dir_glob {
        return Ok(Vec::new());
    }
    let dir_os = utf16_to_os(dir_units);
    let read_target = if dir_units.is_empty() { Path::new(".") } else { Path::new(&dir_os) };
    let Ok(entries) = std::fs::read_dir(read_target) else {
        return Ok(Vec::new());
    };
    let mut matched: Vec<(Vec<u16>, Vec<u16>, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name_units = os_to_utf16(&name);
        if wildcard_match_u16(file_pat, &name_units) {
            let full = if dir_units.is_empty() {
                PathBuf::from(&name)
            } else {
                let mut combined = Vec::with_capacity(dir_units.len() + name_units.len());
                combined.extend_from_slice(dir_units);
                combined.extend_from_slice(&name_units);
                PathBuf::from(utf16_to_os(&combined))
            };
            let sort_key: Vec<u16> = name_units.iter().map(|&u| fold_ascii_u16(u)).collect();
            matched.push((sort_key, name_units, full));
        }
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(matched.into_iter().map(|(_, _, p)| p).collect())
}

/// Cross-check raw `GetCommandLineW()` tokens against `std_args`. Returns
/// `(arg, has_unquoted_glob)` pairs only when token count and every token value
/// match `std_args` 1-to-1; otherwise returns `(arg, false)` for every arg.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn align_with_std_args(raw_tokens: Vec<WinToken>, std_args: Vec<OsString>) -> Vec<(OsString, bool)> {
    if raw_tokens.len() == std_args.len() && raw_tokens.iter().zip(std_args.iter()).all(|(t, s)| t.value == *s) {
        raw_tokens.into_iter().map(|t| (t.value, t.has_unquoted_glob)).collect()
    } else {
        std_args.into_iter().map(|a| (a, false)).collect()
    }
}

/// Return `(arg, has_unquoted_glob)` pairs on Windows, cross-checked against
/// `std::env::args_os()` for zero CRT argv divergence.
#[cfg(windows)]
pub(crate) fn tagged_args_os() -> Vec<(OsString, bool)> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCommandLineW() -> *const u16;
    }
    let std_args: Vec<OsString> = std::env::args_os().collect();
    // Sound: `GetCommandLineW` returns a process-lifetime NUL-terminated UTF-16
    // string owned by the Windows loader.
    let ptr = unsafe { GetCommandLineW() };
    if ptr.is_null() {
        return std_args.into_iter().map(|a| (a, false)).collect();
    }
    let mut len = 0usize;
    // Sound: scanning up to the terminating NUL within the process command line.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // Sound: `ptr..ptr+len` is a valid read-only UTF-16 slice.
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    align_with_std_args(parse_win_cmdline_utf16(slice), std_args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_u16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn parses_quoted_vs_unquoted_wildcards_and_verifies_alignment() {
        let toks = parse_win_cmdline_utf16(&to_u16(r#"b3sum.exe --derive-key "my * key" "*.txt" *.bin dir\a?c.dat"#));
        assert_eq!(toks.len(), 6);
        assert!(!toks[2].has_unquoted_glob);
        assert!(!toks[3].has_unquoted_glob);
        assert!(toks[4].has_unquoted_glob);
        assert!(toks[5].has_unquoted_glob);

        let matching: Vec<OsString> = toks.iter().map(|t| t.value.clone()).collect();
        let aligned = align_with_std_args(toks.clone(), matching);
        assert!(aligned[4].1);

        // Any mismatch with std::env::args_os disables glob tags fail-closed.
        let mismatched = vec![OsString::from("b3sum.exe"), OsString::from("different")];
        let fallback = align_with_std_args(toks, mismatched);
        assert!(fallback.iter().all(|(_, g)| !*g));
    }

    #[test]
    fn wildcard_match_u16_handles_stars_questions_and_unpaired_surrogates() {
        let m = |p: &str, t: &str| wildcard_match_u16(&to_u16(p), &to_u16(t));
        assert!(m("*.bin", "hello.BIN"));
        assert!(m("a?c*.txt", "AbC123.txt"));
        assert!(!m("a?c.txt", "ac.txt"));
        // Unpaired surrogate (0xD800) matches `?` and `*` losslessly.
        let pat = [u16::from(b'a'), u16::from(b'?'), u16::from(b'b')];
        let text = [u16::from(b'a'), 0xD800, u16::from(b'b')];
        assert!(wildcard_match_u16(&pat, &text));
    }

    #[test]
    fn in_place_glob_preserves_order_and_never_injects_dash_filenames_as_flags() {
        let dir = crate::tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("-evil.bin"), b"0").unwrap();
        std::fs::write(dir.path().join("a.bin"), b"1").unwrap();
        std::fs::write(dir.path().join("z.txt"), b"2").unwrap();
        let glob_pat = OsString::from(format!("{}/*.bin", dir.path().display()));
        let other = OsString::from(format!("{}/z.txt", dir.path().display()));
        let parsed = crate::args::parse_from_with_globs([
            (OsString::from("b3sum"), false),
            (OsString::from("-l"), false),
            (OsString::from("16"), false),
            (glob_pat, true),
            (other.clone(), false),
        ])
        .unwrap();
        let crate::args::ParseOutcome::Parsed(p) = parsed else { panic!("expected Parsed") };
        assert_eq!(p.files.len(), 3);
        assert!(p.files[0].to_string_lossy().ends_with("-evil.bin"), "dash file must stay in sorted order: {:?}", p.files);
        assert!(p.files[1].to_string_lossy().ends_with("a.bin"), "files={:?}", p.files);
        assert_eq!(p.files[2], PathBuf::from(other), "trailing operand must stay in order");
    }
}
