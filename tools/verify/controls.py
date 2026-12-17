"""Planted semantic Rust fault controls for b3sum Lean 4 verification (Rule #6).

Each control mutates one operation of b3sum or the locked core in a temporary copy,
re-extracts with Charon + Aeneas, and proves that Lean rejects the proof in
the exact intended module (NOT in Charon, Aeneas, rustc, or a timeout).

Run from the repository root:
    python3 tools/verify/controls.py [OUTPUT_DIR]
"""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
VER = ROOT / 'tools' / 'verify'
sys.path.insert(0, str(VER))
import check
from run import fresh_dir, outside_repo

# (name, rel_path, old_text, new_text, expected_module, profile)
CONTROLS: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        'args_output_format_raw',
        'src/main.rs',
        '            Command::Outboard { format, .. } => args::OutputFormat::Text(format),',
        '            Command::Outboard { .. } => args::OutputFormat::Raw,',
        'Dispatch',
        'dev',
    ),
    (
        'args_len_wrong_default',
        'src/main.rs',
        '            Command::Check { .. } | Command::Outboard { .. } => blake3::OUT_LEN as u64,',
        '            Command::Check { .. } | Command::Outboard { .. } => (blake3::OUT_LEN as u64) + 1,',
        'Dispatch',
        'dev',
    ),
    (
        'args_quiet_invert',
        'src/main.rs',
        '        matches!(self.command, Command::Check { quiet: true })',
        '        matches!(self.command, Command::Check { quiet: false })',
        'Dispatch',
        'dev',
    ),
    (
        'hash_slice_32_empty_input',
        'src/main.rs',
        '        blake3::convenience::hash_with(mode, bytes)',
        '        blake3::convenience::hash_with(mode, &[])',
        'Dispatch',
        'dev',
    ),
    (
        'update_skip_serial',
        'src/main.rs',
        '        hasher.update(input);',
        '        hasher.update(&[]);',
        'Dispatch',
        'dev',
    ),
    (
        'hazard_miss_c1_csi',
        'src/output.rs',
        '    cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp)',
        '    cp < 0x20 || cp == 0x7f || (0x80..=0x9a).contains(&cp)',
        'Output',
        'dev',
    ),
    (
        'hazard_flag_ascii_space',
        'src/output.rs',
        '    cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp)',
        '    cp <= 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp)',
        'Output',
        'dev',
    ),
    (
        'outbuf_flush_no_poison',
        'src/output.rs',
        '            if let Err(e) = res {\n                self.poisoned = true;\n                return Err(e);\n            }',
        '            if let Err(e) = res {\n                return Err(e);\n            }',
        'Output',
        'dev',
    ),
    (
        'write_hash_text_truncate',
        'src/output.rs',
        '    out.write_bytes(&hex_buf[..2 * take])?;',
        '    out.write_bytes(&hex_buf[..take])?;',
        'Output',
        'release',
    ),
    (
        'hex_half_byte_upper_bug',
        'src/check.rs',
        "        b'a'..=b'f' => Ok(b - b'a' + 10),",
        "        b'a'..=b'f' => Ok(b - b'a' + 11),",
        'Check',
        'release',
    ),
    (
        'check_mismatch_accepts',
        'src/check.rs',
        '        out.write_bytes(b": FAILED\\n")?;\n        out.finish_line()?;\n        Ok(false)',
        '        out.write_bytes(b": FAILED\\n")?;\n        out.finish_line()?;\n        Ok(true)',
        'Verdict',
        'dev',
    ),
    (
        'check_file_error_accepts',
        'src/check.rs',
        '            out.finish_line()?;\n            return Ok(false);',
        '            out.finish_line()?;\n            return Ok(true);',
        'Verdict',
        'release',
    ),
    (
        'check_silent_match_rejects',
        'src/check.rs',
        '        Ok(true)\n    } else {\n        out.write_bytes(safe_display.as_bytes())?;',
        '        Ok(!args.quiet())\n    } else {\n        out.write_bytes(safe_display.as_bytes())?;',
        'Verdict',
        'dev',
    ),
    (
        'xof_skip_final_byte',
        'src/output.rs',
        '    while len > 0 {',
        '    while len > 1 {',
        'Emission',
        'dev',
    ),
    (
        'xof_zero_fill',
        'src/output.rs',
        '        output.fill(&mut block[..take_bytes]);',
        '        output.fill(&mut block[..0]);',
        'Emission',
        'release',
    ),
    (
        'xof_emit_stale_suffix',
        'src/output.rs',
        '        emit(&block[..take_bytes])?;',
        '        emit(&block)?;',
        'Emission',
        'dev',
    ),
    (
        'xof_ignore_last_callback_error',
        'src/output.rs',
        '        emit(&block[..take_bytes])?;',
        '        let reply = emit(&block[..take_bytes]); if len > N as u64 { reply?; }',
        'Emission',
        'release',
    ),
    (
        'xof_subtract_capacity',
        'src/output.rs',
        '        len -= take_bytes as u64;',
        '        len -= N as u64;',
        'Emission',
        'release',
    ),
    (
        'ordered_collector_skip_emit',
        'src/main.rs',
        '            self.emitted += 1;',
        '            self.emitted += 2;',
        'Order',
        'release',
    ),
    (
        'args_reject_duplicate_inverted',
        'src/args.rs',
        '    if seen { bail!("the argument \'{flag}\' cannot be used multiple times") } else { Ok(()) }',
        '    if !seen { bail!("the argument \'{flag}\' cannot be used multiple times") } else { Ok(()) }',
        'Outboard',
        'dev',
    ),
    (
        'outboard_value_off_by_one',
        'src/outboard.rs',
        '    if j < layer.whole { cvs[layer.at + j].as_bytes() } else { layer.last.as_bytes() }',
        '    if j <= layer.whole { cvs[layer.at + j].as_bytes() } else { layer.last.as_bytes() }',
        'Outboard',
        'dev',
    ),
    (
        'outboard_node_swapped_children',
        'src/outboard.rs',
        '    out.extend_from_slice(value(cvs, below, 2 * index));\n    out.extend_from_slice(value(cvs, below, 2 * index + 1));',
        '    out.extend_from_slice(value(cvs, below, 2 * index + 1));\n    out.extend_from_slice(value(cvs, below, 2 * index));',
        'Outboard',
        'dev',
    ),
    (
        'outboard_node_post_order',
        'src/outboard.rs',
        '    out.extend_from_slice(value(cvs, below, 2 * index));\n    out.extend_from_slice(value(cvs, below, 2 * index + 1));\n    node(cvs, layers, layer - 1, 2 * index, out);\n    node(cvs, layers, layer - 1, 2 * index + 1, out);',
        '    node(cvs, layers, layer - 1, 2 * index, out);\n    node(cvs, layers, layer - 1, 2 * index + 1, out);\n    out.extend_from_slice(value(cvs, below, 2 * index));\n    out.extend_from_slice(value(cvs, below, 2 * index + 1));',
        'Outboard',
        'release',
    ),
    (
        'outboard_finish_tree_drop_odd_last',
        'src/outboard.rs',
        '        let last = if whole % 2 == 1 { tree.last_parent_cv(&children[whole - 1], &last) } else { last };',
        '        let last = if whole % 2 == 1 { let _ = tree.last_parent_cv(&children[whole - 1], &last); last } else { last };',
        'Outboard',
        'release',
    ),
    (
        'args_is_standard_32_ignores_seek',
        'src/main.rs',
        '            Command::Hash { seek, length, .. } => seek == 0 && length <= blake3::OUT_LEN as u64,',
        '            Command::Hash { seek: _, length, .. } => length <= blake3::OUT_LEN as u64,',
        'Dispatch',
        'dev',
    ),
    (
        'args_seek_returns_zero',
        'src/main.rs',
        '            Command::Hash { seek, .. } => seek,',
        '            Command::Hash { .. } => 0,',
        'Dispatch',
        'release',
    ),
    (
        'outbuf_oversized_skips_poison',
        'src/output.rs',
        '                if res.is_err() {\n                    self.poisoned = true;\n                }',
        '                if res.is_err() {\n                    let _ = self.poisoned;\n                }',
        'Output',
        'dev',
    ),
    (
        'outbuf_write_bytes_wrong_oversized_cmp',
        'src/output.rs',
        '            if bytes.len() >= OUT_BUF_CAP {',
        '            if bytes.len() > OUT_BUF_CAP {',
        'Output',
        'release',
    ),
    (
        'check_is_stdin_role_misses_alias',
        'src/check.rs',
        '        matches!(role, InputRole::StdinDash | InputRole::StdinStreamAlias)',
        '        matches!(role, InputRole::StdinDash)',
        'Check',
        'dev',
    ),
    (
        'ordered_collector_finish_ignores_unstopped',
        'src/main.rs',
        '            self.stopped || self.emitted == self.results.len(),',
        '            self.stopped || self.emitted <= self.results.len(),',
        'Order',
        'dev',
    ),
    (
        'args_is_option_like_treats_dash_as_option',
        'src/args.rs',
        '    bytes.len() > 1 && bytes[0] == b\'-\'',
        '    !bytes.is_empty() && bytes[0] == b\'-\'',
        'Order',
        'release',
    ),
    (
        'win_glob_fold_ascii_wrong_offset',
        'src/win_glob.rs',
        '    if (u16::from(b\'A\')..=u16::from(b\'Z\')).contains(&u) { u + 32 } else { u }',
        '    if (u16::from(b\'A\')..=u16::from(b\'Z\')).contains(&u) { u + 31 } else { u }',
        'Order',
        'release',
    ),
)

CONTROLS += (
    ('packet_pause_on_exact_minimum', 'src/main.rs',
     'if filled > 0 && buffer.len() >= min_read && buffer.len() - filled < min_read {',
     'if filled > 0 && buffer.len() >= min_read && buffer.len() - filled <= min_read {', 'Packet', 'release'),
    ('packet_zero_not_eof', 'src/main.rs',
     'Ok(0) => return Ok((filled, true)),', 'Ok(0) => return Ok((filled, false)),', 'Packet', 'dev'),
    ('packet_write_over_prefix', 'src/main.rs',
     'match reader.read(&mut buffer[filled..]) {', 'match reader.read(&mut buffer[..]) {', 'Packet', 'dev'),
    ('packet_retry_wrong_error', 'src/main.rs',
     'Err(e) if e.kind() == io::ErrorKind::Interrupted => {}',
     'Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}', 'Packet', 'release'),
    ('positioned_moves_cursor', 'src/file_end.rs',
     'Ok(eof) => Ok((eof, false)),', 'Ok(eof) => Ok((eof, true)),', 'Capped', 'dev'),
    ('fallback_with_prefix', 'src/file_end.rs',
     'e.raw_os_error() == Some(libc::ESPIPE) && buf.is_empty()',
     'e.raw_os_error() == Some(libc::ESPIPE) && !buf.is_empty()', 'Capped', 'release'),
    ('cap_invert_eof', 'src/file_end.rs',
     'finish_capped(mode, file, buf, reached_eof, sequential)',
     'finish_capped(mode, file, buf, !reached_eof, sequential)', 'Capped', 'dev'),
    ('promoted_drop_prefix', 'src/file_end.rs',
     'crate::update(&mut hasher, prefix);', 'crate::update(&mut hasher, &[]);', 'Promote', 'dev'),
    ('promoted_restart_at_zero', 'src/file_end.rs',
     'let mut reader = PreadReader::new(file.as_fd(), prefix.len() as u64);',
     'let mut reader = PreadReader::new(file.as_fd(), 0);', 'Promote', 'release'),
    ('promoted_omit_prefix_count', 'src/file_end.rs',
     'bytes_hashed: prefix.len() as u64 + extra, cursor_moved: sequential',
     'bytes_hashed: extra, cursor_moved: sequential', 'Promote', 'release'),
)

OUTPUT_CONTROLS = (
    ('hex_alphabet', 'src/output.rs',
     'b"0123456789abcdef"', 'b"0123456789abcdeF"', 'Hex', 'dev'),
    ('hex_high_shift', 'src/output.rs',
     'HEX[(b >> 4) as usize]', 'HEX[(b >> 3) as usize]', 'Hex', 'dev'),
    ('hex_low_mask', 'src/output.rs',
     'HEX[(b & 0x0f) as usize]', 'HEX[(b & 0x0e) as usize]', 'Hex', 'release'),
    ('hex_overwrite_high', 'src/output.rs',
     'dst[2 * i + 1] = HEX', 'dst[2 * i] = HEX', 'Hex', 'release'),
    ('stdout_zero_kind', 'src/output.rs',
     'io::ErrorKind::WriteZero,', 'io::ErrorKind::Other,', 'Writes', 'release'),
    ('stdout_retry_other', 'src/output.rs',
     'io::ErrorKind::Interrupted => continue', 'io::ErrorKind::WouldBlock => continue', 'Writes', 'dev'),
    ('stdout_repeat_prefix', 'src/output.rs',
     'bytes = &bytes[n..];', 'bytes = &bytes[0..];', 'Writes', 'dev'),
    ('stdout_count_offer', 'src/output.rs',
     'written += n;', 'written += bytes.len();', 'Writes', 'release'),
    ('stdout_fatal_success', 'src/output.rs',
     'Err(e) => return (written, Err(e)),', 'Err(_) => return (written, Ok(())),', 'Writes', 'release'),
    ('stdout_descriptor', 'src/output.rs',
     'libc::write(1, chunk.', 'libc::write(2, chunk.', 'Stdout', 'dev'),
    ('stdout_zero_as_os_error', 'src/output.rs',
     'if rc < 0 { Err(io::Error::last_os_error()) }',
     'if rc <= 0 { Err(io::Error::last_os_error()) }', 'Stdout', 'release'),
    ('stdout_empty_offer', 'src/output.rs',
     'chunk.as_ptr().cast(), chunk.len()', 'chunk.as_ptr().cast(), 0', 'Stdout', 'dev'),
    ('poison_kind', 'src/output.rs',
     'io::ErrorKind::BrokenPipe,', 'io::ErrorKind::WriteZero,', 'Output', 'release'),
    ('path_skip_backslash', 'src/output.rs',
     'escape_terminal_text(&unicode_cow, true)', 'escape_terminal_text(&unicode_cow, false)', 'Layout', 'dev'),
    ('layout_no_names', 'src/output.rs',
     'if format == TextFormat::DigestOnly {', 'if format == TextFormat::Gnu {', 'Layout', 'release'),
    ('layout_separator', 'src/output.rs',
     'out.write_bytes(b"  ")?;', 'out.write_bytes(b"**")?;', 'Layout', 'dev'),
    ('layout_bsd', 'src/output.rs',
     'out.write_bytes(b") = ")?;', 'out.write_bytes(b") - ")?;', 'Layout', 'release'),
    ('layout_newline', 'src/output.rs',
     'out.write_bytes(b"\\n")?;', 'out.write_bytes(b"\\r")?;', 'Layout', 'dev'),
    ('layout_escape', 'src/output.rs',
     'out.write_bytes(b"\\\\")?;', 'out.write_bytes(b"/")?;', 'Layout', 'release'),
    ('layout_lost_flush_error', 'src/output.rs',
     'out.finish_line()?;', 'let _ = out.finish_line();', 'Layout', 'dev'),
    ('raw_truncate', 'src/output.rs',
     'out.write_bytes(&hash.as_bytes()[..take])', 'out.write_bytes(&hash.as_bytes()[..0])', 'Printer', 'release'),
    ('print_lost_callback_error', 'src/output.rs',
     '|out| write_hash_text(&hash, args, out)',
     '|out| { let _ = write_hash_text(&hash, args, out); Ok(()) }', 'Printer', 'dev'),
)
CONTROLS += OUTPUT_CONTROLS

LINUX_CONTROLS = (
    ('nowait_zero_as_eof', 'src/file_end.rs',
     'if rc == 0 && flags == 0 {', 'if rc == 0 {', 'LinuxRead', 'release'),
    ('blocking_error_as_miss', 'src/file_end.rs',
     'if flags != 0 {\n                return Ok(CacheRead::NeedMore(at));',
     'if flags == 0 {\n                return Ok(CacheRead::NeedMore(at));', 'LinuxRead', 'dev'),
    ('cache_lose_previous_count', 'src/file_end.rs',
     'at += rc as usize;', 'at = rc as usize;', 'LinuxRead', 'release'),
    ('sequential_forget_cursor', 'src/file_end.rs',
     'finish_capped(mode, file, &buf, reached_eof, true)',
     'finish_capped(mode, file, &buf, reached_eof, false)', 'LinuxEof', 'dev'),
)


# core/src/... denotes a fresh package copy staged after archive checks.
# The source of each comparison is Rust's actual inline integer template.
SERIAL_CONTROLS = (
    ('pool_threshold', 'src/main.rs', 'len >= POOL_LEN && actual > 1',
     'len > POOL_LEN && actual > 1', 'Schedule', 'dev'),
    ('pool_start', 'src/main.rs', 'else if len >= POOL_START_LEN {',
     'else if len > POOL_START_LEN {', 'Schedule', 'release'),
    ('pool_init', 'src/main.rs', 'init_pool_inner(MAX_THREADS, false) > 1',
     'init_pool_inner(MAX_THREADS, true) > 1', 'Schedule', 'dev'),
    ('serial_choice', 'src/main.rs', 'if use_pool_for(bytes.len()) {',
     'if !use_pool_for(bytes.len()) {', 'Join', 'release'),
    ('compare_self', 'core/src/lib.rs', 'ct::eq_32(&self.0, &other.0)',
     'ct::eq_32(&self.0, &self.0)', 'Compare', 'dev'),
    ('compare_wrong_size', 'core/src/ct.rs', 'b.try_into() else {\n        return false;',
     'b.try_into() else {\n        return true;', 'Compare', 'release'),
    ('parent_counter', 'core/src/tree.rs', 'u8::try_from(crate::BLOCK_LEN).unwrap(), 0, self.flags',
     'u8::try_from(crate::BLOCK_LEN).unwrap(), 1, self.flags', 'Parent', 'release'),
    ('parent_flags', 'core/src/tree.rs', 'self.flags | crate::PARENT | crate::ROOT',
     'self.flags | crate::PARENT & crate::ROOT', 'Parent', 'dev'),
    ('tree_start', 'core/src/tree.rs', 'k.parent_root(&root_children(k, input, 0, 0))',
     'k.parent_root(&root_children(k, input, 0, 1))', 'Walk/Hash', 'dev'),
    ('turn_boundary', 'core/src/lib.rs', 'platform, input.len() >= SME2_SIZED_LEN',
     'platform, input.len() > SME2_SIZED_LEN', 'Platform', 'release'),
    ('load_key', 'core/src/platform.rs', '*word = u32::from_le_bytes(*chunk);',
     '*word = u32::from_le_bytes(*chunk) ^ 1;', 'Key', 'dev'),
    ('context_domain', 'core/src/throughput.rs', 'context.as_bytes(), IV, DERIVE_KEY_CONTEXT)',
     'context.as_bytes(), IV, DERIVE_KEY_CONTEXT | 1)', 'Modes', 'release'),
    ('serial_flags', 'core/src/convenience.rs', 'crate::hash_serial_cold(input, key, flags)',
     'crate::hash_serial_cold(input, key, 0)', 'Modes', 'dev'),
    ('core_acquire', 'core/src/platform.rs',
     'is_initialized_word(DETECTED.load(core::sync::atomic::Ordering::Acquire))',
     'is_initialized_word(DETECTED.load(core::sync::atomic::Ordering::Relaxed))', 'Publication', 'dev'),
    ('core_premature', 'core/src/platform.rs', '        if code == 0 {',
     '        if code == 0 && DETECTED.load(core::sync::atomic::Ordering::Relaxed) == 0 {', 'Publication', 'dev'),
    ('core_mask', 'core/src/platform.rs', '(detected & 0xff00) + platform as u16',
     '(detected & 0x7f00) + platform as u16', 'Publication', 'release'),
    ('core_owner', 'core/src/self_test.rs', '| u64::from(unsafe { getpid() }.cast_unsigned());',
     '| u64::from(unsafe { getpid() }.cast_unsigned()) | 1;', 'Initialize', 'dev'),
    ('core_claim', 'core/src/self_test.rs',
     '        match INIT_STATE.compare_exchange(expected, running_tag, Acquire, Acquire) {\n'
     '            Ok(_) => {\n'
     '                let failed = Failed;\n'
     '                run();',
     '        run();\n'
     '        match INIT_STATE.compare_exchange(expected, running_tag, Acquire, Acquire) {\n'
     '            Ok(_) => {\n'
     '                let failed = Failed;', 'Initialize', 'dev'),
    ('core_publish', 'core/src/platform.rs', 'with_platform(detected, self as u8), Release, Relaxed)',
     'with_platform(detected, self as u8), Relaxed, Relaxed)', 'Initialize', 'dev'),
    ('core_finish', 'core/src/self_test.rs', 'INIT_STATE.store(2, Release);',
     'INIT_STATE.store(1, Release);', 'Initialize', 'release'),
)
ARM_COMPARE = (
    ('compare_lane', 'core/src/ct.rs', 'ldp {b1}, {t}, [{b}, #16]',
     'ldp {b1}, {t}, [{b}]', 'Compare', 'dev'),
    ('compare_cancel', 'core/src/ct.rs', 'orr {a1}, {a1}, {b0}',
     'eor {a1}, {a1}, {b0}', 'Compare', 'release'),
    ('core_turn', 'core/src/platform.rs', 'if sme2_sized && matches!(platform,',
     'if matches!(platform,', 'Platform', 'dev'),
)
INTEL_COMPARE = (
    ('compare_lane', 'core/src/ct.rs', 'xor {tmp}, qword ptr [{b} + 24]',
     'xor {tmp}, qword ptr [{b} + 16]', 'Compare', 'dev'),
    ('compare_cancel', 'core/src/ct.rs', 'or  {acc}, {tmp}",\n                "test {acc}, {acc}',
     'xor {acc}, {tmp}",\n                "test {acc}, {acc}', 'Compare', 'release'),
)


def serial_cases(target: str):
    return SERIAL_CONTROLS + (ARM_COMPARE if check.locked.arm(target) else INTEL_COMPARE)


# Change the Rust, not an operation after the control-flow check.
LINE_CONTROLS = (
    ('line_cap', 'src/check.rs', 'MAX_CHECK_LINE_BYTES: usize = 1 << 20',
     'MAX_CHECK_LINE_BYTES: usize = 1 << 19', 'Manifest/Scan', 'release'),
    ('line_lf', 'src/check.rs', r"avail.iter().position(|&b| b == b'\n')",
     r"avail.iter().position(|&b| b == b'\r')", 'Manifest/Scan', 'dev'),
    ('line_before_lf', 'src/check.rs', 'newline.map_or(avail.len(), |pos| pos + 1)',
     'newline.map_or(avail.len(), |pos| pos)', 'Manifest/Scan', 'release'),
    ('line_interrupted', 'src/check.rs', 'io::ErrorKind::Interrupted => continue',
     'io::ErrorKind::WouldBlock => continue', 'Manifest/Step', 'dev'),
    ('line_inclusive', 'src/check.rs', 'take > max_bytes - raw.len()',
     'take >= max_bytes - raw.len()', 'Manifest/Step', 'release'),
    ('line_consume', 'src/check.rs', 'reader.consume(take);',
     'let offered = avail.len(); reader.consume(offered);', 'Manifest/Step', 'dev'),
    ('line_copy', 'src/check.rs', 'raw.extend_from_slice(&avail[..take]);',
     'raw.extend_from_slice(&avail[..avail.len()]);', 'Manifest/Step', 'release'),
    ('line_stop', 'src/check.rs', 'if newline.is_some() {',
     'if !newline.is_some() {', 'Manifest/Step', 'dev'),
    ('line_remaining', 'src/check.rs', 'take > max_bytes - raw.len()',
     'take > max_bytes', 'Manifest/Step', 'release'),
    ('line_long', 'src/check.rs', 'return Ok(Some(Err(format_err!("Check line exceeds maximum length"))));',
     'return Ok(None);', 'Manifest/Record', 'dev'),
    ('line_invalid', 'src/check.rs', 'Err(_) => Ok(Some(Err(format_err!("Invalid UTF-8 in check line"))))',
     'Err(_) => Ok(None)', 'Manifest/Record', 'release'),
    ('line_empty', 'src/check.rs', 'if raw.is_empty() {', 'if !raw.is_empty() {', 'Manifest/Record', 'dev'),
)


PARSE_CONTROLS = (
    ('parse_bsd', 'src/check.rs', 's.rsplit_once(") = ")',
     's.rsplit_once(") : ")', 'Parse/Boundary', 'dev'),
    ('parse_gnu', 'src/check.rs', 'body.split_once("  ")',
     'body.split_once(" *")', 'Parse/Boundary', 'release'),
    ('parse_swap', 'src/check.rs', '.map(|(p, h)| (h, p))',
     '.map(|(p, h)| (p, h))', 'Parse/Boundary', 'dev'),
    ('parse_null', 'src/check.rs', r"if utf8_path.contains('\0')",
     r"if !utf8_path.contains('\0')", 'Parse/Boundary', 'dev'),
    ('parse_replacement', 'src/check.rs', r"if utf8_path.contains('\u{FFFD}')",
     r"if !utf8_path.contains('\u{FFFD}')", 'Parse/Boundary', 'release'),
    ('parse_raw', 'src/check.rs', '!file_str.chars().any(is_terminal_hazard)',
     'file_str.chars().any(is_terminal_hazard)', 'Parse/Response', 'release'),
    ('parse_mark', 'src/check.rs', 'if stripped.is_some() {',
     'if !stripped.is_some() {', 'Parse/Response', 'dev'),
    ('parse_post', 'src/check.rs', 'check_for_invalid_characters(&file_path_string)?;',
     'check_for_invalid_characters(file_str)?;', 'Parse/Response', 'release'),
    ('parse_name', 'src/check.rs', '!file_path_string.is_empty(), "empty file path"',
     'file_path_string.is_empty(), "empty file path"', 'Parse/Response', 'dev'),
    ('parse_display', 'src/check.rs', r'Some("\\".to_string() + file_str)',
     r'Some("/".to_string() + file_str)', 'Parse/Response', 'release'),
    ('parse_high', 'src/check.rs', '16 * hex_half_byte(pair[0])?',
     '15 * hex_half_byte(pair[0])?', 'Parse/Step', 'release'),
    ('parse_low', 'src/check.rs', '+ hex_half_byte(pair[1])?',
     '+ hex_half_byte(pair[0])?', 'Parse/Step', 'dev'),
    ('parse_from', 'core/src/lib.rs', 'pub const fn from_bytes(bytes: [u8; OUT_LEN]) -> Self {\n        Self(bytes)',
     'pub const fn from_bytes(_bytes: [u8; OUT_LEN]) -> Self {\n        Self([0; OUT_LEN])', 'Parse/Construct', 'release'),
)


DECODE_CONTROLS = (
    ('escape_shift', 'src/check.rs', 'cp = (cp << 4) |', 'cp = (cp << 3) |', 'Decode/Advance', 'release'),
    ('escape_digit', 'src/check.rs',
     'let nib = hex_half_byte(b).map_err(|_| format_err!("Invalid backslash escape"))?;',
     'let nib = hex_half_byte(b).map_err(|_| format_err!("Invalid hex"))?;', 'Decode/Advance', 'dev'),
    ('escape_final', 'src/check.rs', 'unescaped.push_str(path);', 'unescaped.push_str("trail");', 'Decode/Lead', 'dev'),
    ('escape_slash', 'src/check.rs', 'ensure!(i < path.len() - 1,',
     'ensure!(i <= path.len() - 1,', 'Decode/Lead', 'release'),
    ('escape_short', 'src/check.rs', r"unescaped.push('\\');" + '\n                path = &rest[1..];',
     r"unescaped.push('\\');" + '\n                path = &rest[0..];', 'Decode/Short', 'release'),
    ('escape_digit2', 'src/check.rs', 'let lo = hex_half_byte(bytes[2])',
     'let lo = hex_half_byte(bytes[1])', 'Decode/Hex', 'dev'),
    ('escape_ascii', 'src/check.rs', 'ensure!(val <= 0x7f,', 'ensure!(val <= 0x80,', 'Decode/Hex', 'release'),
    ('escape_three', 'src/check.rs', 'path = &rest[3..];', 'path = &rest[2..];', 'Decode/Hex', 'dev'),
    ('escape_length', 'src/check.rs', '(1..=6).contains(&hex.len())',
     '(1..=7).contains(&hex.len())', 'Decode/Unicode', 'release'),
    ('escape_scalar', 'src/check.rs', 'char::from_u32(cp).ok_or_else',
     'char::from_u32(cp & 0xffff).ok_or_else', 'Decode/Unicode', 'dev'),
    ('escape_right', 'src/check.rs', 'path = &after_brace[end + 1..];',
     'path = &after_brace[end + 0..];', 'Decode/Unicode', 'release'),
)


def cases_for(target: str):
    return (CONTROLS + (LINUX_CONTROLS if check.linux(target) else ()) + serial_cases(target)
            + LINE_CONTROLS + PARSE_CONTROLS + DECODE_CONTROLS)


# As in BLAKE3 tools/verify/api/control_result.py, require a positive
# proof diagnostic, not just a process that exited unsuccessfully.
_LOCATION = re.compile(r'^(.+\.lean):\d+:\d+: error(?:\([^)]*\))?: (.*)$')
_UNLOCATED = re.compile(r'(?:^|:)\s*error(?:\([^)]*\))?:', re.I)
_SECONDARY = {'This simp argument is unused:', 'unused termination hints, function is not recursive',
              '`simp` made no progress'}
_PROOF_ERRORS = ('unsolved goals', 'Tactic `', 'Type mismatch', 'Application type mismatch',
                 'Not a definitional equality: the left-hand side', 'omega could not')
_INVALID = ('timeout', 'timed out', 'maximum number of steps', 'maximum number of heartbeats',
            'maximum recursion depth', 'deep recursion', 'excessive memory consumption',
            'out of memory', 'stack overflow', 'unknown identifier', 'unknown constant',
            'unknown module', 'object file', 'failed to import', 'failed to synthesize',
            'internal error', 'segmentation fault', 'panicked')


def proof_error(failure: check.LeanFailure, module: str) -> str | None:
    if failure.module != module or failure.rc != 1:
        return None
    found = None
    for line in failure.output.splitlines():
        loc = _LOCATION.match(line)
        message = loc[2] if loc else line
        # ErrorKind.Interrupted in a goal is not an interrupted proof process.
        diagnostic = message.replace('ErrorKind.Interrupted', '')
        if any(word in diagnostic.lower() for word in (*_INVALID, 'interrupted')):
            return None
        if not loc:
            if _UNLOCATED.search(line):
                return None
            continue
        if not ('/' + loc[1]).endswith('/' + module + '.lean'):
            return None
        if message in _SECONDARY:
            continue
        if not message.startswith(_PROOF_ERRORS):
            return None
        found = found or line
    return found


# Pinned Lean pretty printer. A failure in the right module still has
# to show the intended disagreement, not just a broken helper or lint.
INPUT_GOALS = {
    'packet_pause_on_exact_minimum': ('n ≤ minimum', '(k, false)'),
    'packet_zero_not_eof': ('(k, false)', '(k, true)'),
    'packet_write_over_prefix': ('SliceIndexRangeFullSlice', 'index_mut_back'),
    'packet_retry_wrong_error': ('FileCalls.kind e = core.io.error.ErrorKind.Interrupted', 'ControlFlow.cont'),
    'positioned_moves_cursor': ('(eof, true)', '(eof, false)'),
    'fallback_with_prefix': ('Err e, f, endBuf', 'CapReadKind.Sequential'),
    'cap_invert_eof': ('finish_capped mode f', '¬eof'),
    'promoted_drop_prefix': ('Std.Array.empty U8', 'update first'),
    'promoted_restart_at_zero': ('PreadReader.Insts', 'offset := 0#u64'),
    'promoted_omit_prefix_count': ('bytes_hashed := n', 'bytes_hashed := total'),
    'nowait_zero_as_eof': ('CacheRead.Eof i', 'ControlFlow.cont (i, t, 0#i32)'),
    'blocking_error_as_miss': ('CacheRead.NeedMore i', 'Err FileCalls.last'),
    'cache_lose_previous_count': ('(0#usize, t, 0#i32)', '(i, t, 0#i32)'),
    'sequential_forget_cursor': ('eof false', 'eof true'),
}


def require_input_goal(name: str, diagnostic: str, output: str) -> None:
    detail = output.split(diagnostic, 1)[1]
    first = re.split(r'(?m)^.+\.lean:\d+:\d+: error', detail, maxsplit=1)[0]
    context, _, goal = first.partition('⊢')
    normalized = ' '.join(goal.split())
    assert all(term in normalized for term in INPUT_GOALS[name]), (name, normalized)
    if name == 'packet_retry_wrong_error':
        assert 'ErrorKind.WouldBlock' in context, name


# Required fragments of the actual goal, not merely the tactic text or
# hypotheses. The expected operand sometimes reduces away in the goal;
# in those cases check its earlier equation in the local context too.
STRICT_GOALS = {
    # Preserve the called services even when the serial worker drops the
    # input or the odd-tail call's reply is discarded. This keeps both
    # inherited controls subject to the same external signature pins.
    'update_skip_serial': ('Std.Array.empty U8', 'data := h.data ++ ↑input'),
    'outboard_finish_tree_drop_odd_last': ('last_parent_cv th c top.last', 'last := top.last'),
    'hex_alphabet': ('101#u8, 70#u8]', 'u8of (hexChar i)'),
    'hex_high_shift': ('b >>> 3#i32', 'ok (cont (atByte src j, out))'),
    'hex_low_mask': ('b &&& 14#u8', 'first.update l i7'),
    'hex_overwrite_high': ('first.update i', 'hexChar ((byte b).toNat % 16)'),
    'stdout_zero_kind': ('ErrorKind.Other', 'ErrorKind.WriteZero'),
    'stdout_retry_other': ('FileCalls.kind e = core.io.error.ErrorKind.Interrupted', 'ControlFlow.cont (b, t, k)'),
    'stdout_repeat_prefix': ('start := 0#usize', 'ControlFlow.cont (rest b n,'),
    'stdout_count_offer': ('k.wrapping_add (Slice.len b)', 'Packet.next k (width b n)'),
    'stdout_fatal_success': ('(k, core.result.Result.Ok ())', '(k, core.result.Result.Err e)'),
    'stdout_descriptor': ('FileCalls.write 2#i32 b', 'FileCalls.write 1#i32 b'),
    'stdout_zero_as_os_error': ('↑rc ≤ 0', '↑rc < 0'),
    'stdout_empty_offer': ('FileCalls.write 1#i32 b 0#usize', 'FileCalls.write 1#i32 b (Slice.len b)'),
    'poison_kind': ('ErrorKind.WriteZero', 'ErrorKind.BrokenPipe'),
    'path_skip_backslash': ('escape_terminal_text raw false', 'filepath_string := original'),
    'layout_no_names': ('TextFormat.eq args.TextFormat.Gnu args.TextFormat.Gnu', 'write_bytes x.2 v.bytes'),
    'layout_separator': ('[42#u8, 42#u8]', '[32#u8, 32#u8]'),
    'layout_bsd': ('[41#u8, 32#u8, 45#u8, 32#u8]', '[41#u8, 32#u8, 61#u8, 32#u8]'),
    'layout_newline': ('[13#u8]', '[10#u8]'),
    'layout_escape': ('[47#u8]', '[92#u8]'),
    'layout_lost_flush_error': ('ok (core.result.Result.Ok (), b)', 'core.result.Result.Err (err.Error.Io'),
    'raw_truncate': ('h { «end» := 0#usize }', 'o.write_bytes s'),
    'print_lost_callback_error': ('core.result.Result.Ok (), tupled_args1', '= output.write_hash_text h a o'),
    'write_hash_text_truncate': ('hb1 { «end» := take }', 'Layout.put [s3] Layout.done ob'),
}
STRICT_CONTEXT = {
    'hex_high_shift': 'b >>> 4#i32',
    'hex_low_mask': 'b &&& 15#u8',
    'hex_overwrite_high': 'first.update l',
    'stdout_retry_other': 'ErrorKind.WouldBlock',
    'path_skip_backslash': 'escape_terminal_text raw true',
    'raw_truncate': 'h { «end» := n } = ok s',
}


def spaced(text: str) -> str:
    """Normalize pretty-print line breaks but preserve quoted delimiters."""
    return re.sub(r'"(?:\\.|[^"\\])*"|\s+', lambda m: m[0] if m[0][0] == '"' else ' ', text).strip()


def disagreements(output: str, *, literals=False):
    lines = output.splitlines()
    errors = [(i, m[2]) for i, line in enumerate(lines) if (m := _LOCATION.match(line))]
    for n, (i, msg) in enumerate(errors):
        if msg in _SECONDARY:
            continue
        # One proof diagnostic can include several cases. Never borrow
        # a missing operand from a later goal, error, or linter message.
        end = errors[n+1][0] if n+1 < len(errors) else len(lines)
        context, _, goals = '\n'.join(lines[i+1:end]).partition('⊢')
        first = re.split(r'(?m)^case |^⊢', goals, maxsplit=1)[0]
        yield msg, ' '.join(context.split()), (spaced(first) if literals else ' '.join(first.split())), first == goals


def require_disagreement(name: str, output: str, expected: tuple[str, str], witness: str = '') -> None:
    count = 0
    for _, context, goal, _ in disagreements(output):
        assert all(term in goal for term in expected), (name, goal[:800])
        assert witness in context, name
        count += 1
    # Both sides of the retry test and both forms of Cow are checked.
    assert count == (2 if name in ('stdout_retry_other', 'path_skip_backslash') else 1), (name, count)


def require_strict_goal(name: str, output: str) -> None:
    require_disagreement(name, output, STRICT_GOALS[name], STRICT_CONTEXT.get(name, ''))


# When Lean reduces one side using a hypothesis, require the hypothesis
# too. e.g. the wrong threshold demands at most one worker *at* 512 KiB.
SERIAL_GOALS = {
    'pool_threshold': ('↑n ≤ 524288', '→ ↑w ≤ 1'),
    'pool_start': ('if 4194304 < ↑n', 'if 4194304 ≤ ↑n'),
    'pool_init': ('Replies.initializePool 1024#usize true', 'Replies.initializePool 1024#usize false'),
    'serial_choice': ('blake3_servil.throughput.update_multithreaded hasher x', '= serial mode x'),
    'compare_self': ('ok (decide (x = x))', 'ok (decide (x = y))'),
    'compare_wrong_size': ('ok true', '= ok false'),
    'parent_counter': ('(joined l r) 64#u8 1#u64', '(joined l r) 64#u8 0#u64'),
    'parent_flags': ('k.flags ||| 4#u8 &&& 8#u8', 'k.flags ||| 4#u8 ||| 8#u8'),
    'tree_start': ('tree.root_children ops k x 0#usize 1#u64', 'Blake3.parentNode d.key d.mode'),
    'turn_boundary': ('Slice.len x > 16384#usize', '16384 ≤ (↑x).length'),
    'load_key': ('from_le_bytes (split p)[k] ^^^ 1#u32', 'from_le_bytes (↑(split p))[k])'),
    'context_domain': ('32#u8 ||| 1#u8', 'hash_serial s IV i1'),
    'serial_flags': ('hash_serial_cold x k 0#u8', '= ok h'),
    'compare_cancel': ('load q 16 eq32._proof_3 = load p 24 eq32._proof_4 ^^^ load q 24',
                       'load p 24 ⋯ = load q 24 ⋯'),
    'core_acquire': ('Machine.startup.read { initial := 0#u16 } core.sync.atomic.Ordering.Relaxed',
                     '= ok (lo != 0#u8)'),
    'core_premature': ('if slot hi 0#u8 = 0#u16 then fail Error.panic else ok 0#u8', '= fail Error.panic'),
    'core_mask': ('U16.wrapping_add (slot hi old &&& 32512#u16)', '= ok (slot hi new)'),
    'core_owner': ('self_test.ensure_slow_loop (owner pid ||| 1#u64) 0#u64',
                   '= self_test.ensure_slow_loop (owner pid) 0#u64'),
    'core_claim': ('let _ ← self_test.run claim complete ok (done ())',
                   'claim let _ ← self_test.run complete ok (done ())'),
    'core_publish': ('core.sync.atomic.Ordering.Relaxed core.sync.atomic.Ordering.Relaxed',
                     '(slot hi (tag p)) core.sync.atomic.Ordering.Release core.sync.atomic.Ordering.Relaxed'),
    'core_finish': ('Machine.startup.finish { initial := 0#u64 } 1#u64 core.sync.atomic.Ordering.Release',
                    'complete ok (done ())'),
}
SERIAL_CONTEXT = {
    'pool_threshold': 'small : 524288 ≤ ↑n',
    'serial_choice': 'pool_api.use_pool_for (Slice.len x) = ok false',
    'compare_wrong_size': 'bad : ¬y.len = 32#usize',
    'tree_start': 'tree.root_children ops k x 0#usize 0#u64 = ok',
    'context_domain': 'run : hash_serial s IV 32#u8 = ok h',
    'serial_flags': 'run : hash_serial_cold x k f = ok h',
    'core_acquire': 'read : Machine.startup.read { initial := 0#u16 } core.sync.atomic.Ordering.Acquire = ok (slot hi lo)',
    'core_premature': 'read : Machine.startup.read { initial := 0#u16 } core.sync.atomic.Ordering.Relaxed = ok (slot hi 0#u8)',
    'core_mask': 'x : UScalar UScalarTy.U16 := slot hi old &&& 65280#u16',
    'core_finish': 'finish : Machine.startup.finish { initial := 0#u64 } 2#u64 core.sync.atomic.Ordering.Release = complete',
}


def serial_goals(target: str):
    arm = check.locked.arm(target)
    wrong = 8 if arm else 16
    extra = {'compare_lane': (f'load p 24 eq32._proof_4 = load q {wrong} ',
                              'load p 24 ⋯ = load q 24 ⋯')}
    if arm:
        extra['core_turn'] = ('core.sync.atomic.AtomicBoolAlign1U8.load b1 core.sync.atomic.Ordering.Relaxed',
                              '= ok { platform := p, held := false }')
    return SERIAL_GOALS | extra


def require_serial_goal(name: str, target: str, output: str) -> None:
    require_disagreement(name, output, serial_goals(target)[name], SERIAL_CONTEXT.get(name, ''))


# One (mutant, required, local witness) per proof diagnostic. In particular
# check the fitting case of >=, not just the failing simplification when
# the offered portion is strictly too large. No crossing case boundaries.
_NONE = 'ok (core.result.Result.Ok none, u, t)'
_INVALID_LINE = 'err.Error.Msg "Invalid UTF-8 in check line"'
_STATES = ('v, true', 'u, false', 'v, true')  # overflow, fits, already long
LINE_GOALS = {
    'line_cap': [('1#usize <<< 19#i32', 'ok 1048576#usize', 'amount : 1#usize <<< 20#i32')],
    'line_lf': [('decide (b = 13#u8)', 'decide (b = 10#u8)', 'b : U8')],
    'line_before_lf': [('ok i', 'ok n', 'v : ↑n = ↑i + 1')],
    'line_interrupted': [('Services.kind e = core.io.error.ErrorKind.WouldBlock',
                          'Services.kind e = core.io.error.ErrorKind.Interrupted then ok (ControlFlow.cont',
                          'fill : d.fill_buf r = ok (core.result.Result.Err e, t)')],
    'line_inclusive': [('if n ≥ left then', 'ControlFlow.cont (z, v, true)', 'gt : n > left'),
                       ('if n ≥ left then', 'ControlFlow.cont (z, u, false)', 'le : ¬n > left')],
    'line_remaining': [('if n > m then', 'ControlFlow.cont (z, v, true)', 'small : ↑m < (↑v).length + ↑n'),
                       ('if n > m then', 'ControlFlow.cont (z, u, false)', 'len : ↑left = ↑m - (↑v).length')],
    'line_consume': [('d.consume t (Slice.len s)', 'let z ← d.consume t n if last = true then ok '
                      f'(ControlFlow.done (core.result.Result.Ok none, z, {state}))', 'cut : Cut s n last')
                     for state in _STATES],
    'line_copy': [('s { «end» := Slice.len s }', 'ControlFlow.cont (z, u, false)',
                   's { «end» := n } = ok part')],
    'line_stop': [(f'if last = true then ok (ControlFlow.cont (reader2, {state}))',
                   f'if last = true then ok (ControlFlow.done (core.result.Result.Ok none, z, {state}))',
                   'finish : core.option.Option.is_some pos = last') for state in _STATES],
    'line_long': [(_NONE, 'err.Error.Msg "Check line exceeds maximum length"',
                   'ok (core.result.Result.Ok none, t, u, true)')],
    'line_invalid': [(_NONE, _INVALID_LINE, 'valid : ¬(encoded ↑u).IsValidUTF8')],
    'line_empty': [('core.str.converts.from_utf8 (alloc.vec.Vec.deref u)', _NONE, 'emp : ↑u = []'),
                   (_NONE, 'some (core.result.Result.Ok (alloc.vec.Vec.deref u))', 'valid : (encoded ↑u).IsValidUTF8'),
                   (_NONE, _INVALID_LINE, 'valid : ¬(encoded ↑u).IsValidUTF8')],
}


# Keep the two spaces *inside* the GNU delimiter, and both outcomes of
# each post-decoding error guard. A changed write must be the deferred
# update on this iteration, not an unrelated slot in an enclosing proof.
_TAGGED = 'core.str.Str.rsplit_once SharedBStr.Insts.CoreStrPatternPattern s '
_GNU = 'core.str.Str.split_once SharedBStr.Insts.CoreStrPatternPattern s '
_NULL = 'if Char.ofNat 0 ∈ s.toList then '
_REPLACED = 'if Char.ofNat 65533 ∈ s.toList then '
_PATH = r'escaped_display := some ("\\" ++ s), file_path := path'
_REJECT = 'ok (done (core.result.Result.Err e))'
_REVIEWED = 'post : check.check_for_invalid_characters path = ok (core.result.Result.Err e)'
_ELIGIBLE = 'reply : Decoder.decode s = ok (core.result.Result.Ok path)'
_HIGH = 'lift (U8.wrapping_mul 15#u8 hi)'
_PROD = 'prod : lift (U8.wrapping_mul 16#u8 hi) = ok z'
PARSE_GOALS = {
    'parse_bsd': [(_TAGGED + '") : "', _TAGGED + '") = "', 's : String')],
    'parse_gnu': [(_GNU + '" *"', _GNU + '"  "', 's : String')],
    'parse_swap': [('ok (path, hash)', 'ok (hash, path)', 'path hash : String')],
    'parse_null': [(_NULL + _REPLACED + 'ok (core.result.Result.Err',
                    _NULL + 'ok (core.result.Result.Err (err.Error.Msg "Null character in path"', 's : String')],
    'parse_replacement': [(_REPLACED + 'ok (core.result.Result.Ok ())',
        _REPLACED + 'ok (core.result.Result.Err (err.Error.Msg "Unicode replacement character in path"', 's : String')],
    'parse_raw': [('err.Error.Msg "Control or bidirectional character in check line"', right, 'safe : printable s')
                  for right in (_PATH, _REJECT)],
    'parse_mark': [('escaped_display := none, file_path := s', right, _ELIGIBLE) for right in (_PATH, _REJECT)],
    'parse_post': [(_PATH, _REJECT, _REVIEWED)],
    'parse_name': [('err.Error.Msg "empty file path"', right, 'hasName : path ≠ ""') for right in (_PATH, _REJECT)],
    'parse_display': [('escaped_display := some ("/" ++ s), file_path := path', _PATH, _ELIGIBLE)],
    'parse_high': [(_HIGH, 'z.fst.slice.setAtNat i x', _PROD), (_HIGH, _REJECT, _PROD)],
    'parse_low': [('let byte ← z + hi', 'z.fst.slice.setAtNat i x', 'add : z + lo = ok x')],
    'parse_from': [('ok (Array.repeat 32#usize 0#u8)', 'ok h', 'h : Std.Array U8 32#usize')],
}


# A token that the changed decoder would consume or reject, and the
# expected reply. Keep the bad-digit and invalid-scalar exits distinct.
_ESCAPE_ERR = 'ok (done (core.result.Result.Err (err.Error.Msg "Invalid backslash escape")))'
_ESCAPE_BAD = 'ok (done invalid)'
_HEX_OK = 'ok (cont (t, acc ++ a ++ String.ofList [Char.ofNat (16 * ↑h + ↑l)]))'
_UNI_OK = 'ok (cont (t, acc ++ a ++ String.ofList [Char.ofNat (number ds)]))'
_UTF8_SEVEN = '{ start := 1#usize, «end» := 7#usize, exhausted := false } l'
_SCALAR = 'lift (cp &&& 65535#u32) let r2 ← match if (↑i5).isValidChar'
_VALID = '(number ds).isValidChar'
DECODE_GOALS = {
    'escape_shift': [('cp.wrapping_shl (IScalar.hcast UScalarTy.U32 3#i32) ||| core.convert.num.FromU32U8.from v',
                      'z ||| core.convert.num.FromU32U8.from v)',
                      'lift (cp.wrapping_shl (IScalar.hcast UScalarTy.U32 4#i32)) = ok z')],
    'escape_digit': [('ok (err.Error.Msg "Invalid hex")', 'ok (err.Error.Msg "Invalid backslash escape")',
                      'hex : check.hex_half_byte b = ok (core.result.Result.Err e)')],
    'escape_final': [('acc ++ decode_api.toStr "trail"', 'ok (done (core.result.Result.Ok (acc ++ s)))',
                      'no : core.str.Str.find Char.Insts.CoreStrPatternPattern s (Char.ofNat 92) = ok none')],
    'escape_slash': [('↑i ≤ ↑p →', _ESCAPE_ERR, 'no : ¬i < p')],
    'escape_short': [(r"(String.ofList ['\\'] ++ b) { start := 0#usize }",
                      r"ok (cont (b, acc ++ a ++ String.ofList ['\\']))",
                      r"(String.ofList ['\\'] ++ b) { start := 1#usize } = ok b")],
    'escape_digit2': [('let val2 ← i6 + hv', _ESCAPE_ERR, 'call : check.hex_half_byte y = ok (core.result.Result.Err e)'),
                      ('let val2 ← m + hv', _HEX_OK, 'add : m + lv = ok b'),
                      ('let val2 ← m + hv', _ESCAPE_BAD, 'add : m + lv = ok b')],
    'escape_ascii': [('if 16 * ↑h + ↑l ≤ 128', _HEX_OK, 'low : 16 * ↑h + ↑l ≤ 127'),
                     ('if 16 * ↑h + ↑l ≤ 128', _ESCAPE_BAD, 'low : ¬16 * ↑h + ↑l ≤ 127')],
    'escape_three': [('("x" ++ digits [h, l] ++ t) { start := 2#usize }', _HEX_OK,
                      '("x" ++ digits [h, l] ++ t) { start := 3#usize } = ok t')],
    'escape_length': [(_UTF8_SEVEN, _ESCAPE_BAD, 'okSize : ¬(1 ≤ x.utf8ByteSize ∧ x.utf8ByteSize ≤ 6)'),
                      (_UTF8_SEVEN, _ESCAPE_BAD, 'run : walk { slice := w, i := 0 } 0#u32 = ok (z, some invalid)'),
                      (_UTF8_SEVEN, _ESCAPE_ERR, 'valid : ¬' + _VALID), (_UTF8_SEVEN, _UNI_OK, 'valid : ' + _VALID)],
    'escape_scalar': [(_SCALAR, _ESCAPE_ERR, 'valid : ¬' + _VALID), (_SCALAR, _UNI_OK, 'valid : ' + _VALID)],
    'escape_right': [('let i5 ← lift (k.wrapping_add 0#usize)', _UNI_OK, 'plus : lift (k.wrapping_add 1#usize) = ok j')],
}


def require_line_goal(name: str, output: str) -> None:
    def term(text):
        return r"(?<![\w'])" + re.escape(text) + r"(?![\w'])"

    expected = (DECODE_GOALS | PARSE_GOALS | LINE_GOALS)[name]
    observed = list(disagreements(output, literals=name not in LINE_GOALS))
    # A secondary unused-argument notice may not hide an extra goal.
    assert output.count('⊢') == len(observed) == len(expected), (name, len(observed))
    for (left, right, witness), (msg, context, goal, single) in zip(expected, observed, strict=True):
        assert msg == 'unsolved goals' and single and goal, name
        assert re.search(term(witness), context), (name, witness)
        if name in DECODE_GOALS:
            # The expected observation is the final reply, not a
            # subexpression from an unrelated arm inside the loop.
            lhs, eq, rhs = goal.rpartition(' = ')
            assert eq and re.search(term(left), lhs) and re.search(term(right) + '$', rhs), (name, goal[:800])
        else:
            assert re.search(term(left) + '.* = .*' + term(right), goal), (name, goal[:800])


def copy_crate(dst: Path) -> None:
    dst.mkdir(parents=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'src', 'build.rs', 'build_version.rs'):
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, dst / name)
        elif src.is_file():
            shutil.copy2(src, dst / name)


def run_control(ctrl, target: str, work_root: Path, env: dict, aeb: Path, leanbin: Path, baseline: Path) -> dict:
    name, rel, old, new, expected_mod, prof = ctrl
    t0 = time.monotonic()
    cdir = outside_repo(work_root / name)
    cdir.mkdir(parents=True)
    csrc = cdir / 'src_copy'
    cout = cdir / 'out'
    copy_crate(csrc)
    fault = None
    if rel.startswith('core/'):
        fault = (rel.removeprefix('core/'), old, new)
        expected_change = 'Api/Digest' if name in ('compare_cancel', 'compare_lane') else 'Api/Funs'
    else:
        fpath = csrc / rel
        text = fpath.read_text()
        count = text.count(old)
        assert count == 1, f'control {name}: expected 1 match in {rel}, got {count}'
        fpath.write_text(text.replace(old, new, 1))
        if ctrl in DECODE_CONTROLS:
            expected_change = 'Decode/Funs'
        elif ctrl in PARSE_CONTROLS:
            expected_change = 'Parse/Funs'
        elif ctrl in LINE_CONTROLS:
            expected_change = 'Manifest/Funs'
        else:
            expected_change = 'Pool/Funs' if expected_mod == 'Schedule' else 'B3sum/Funs'

    # Same translation, target, profile, binder and Lean flags as the baseline.
    # Only a module-specific Lean failure is even a candidate for evidence.
    proofs, generated = check.plan(target, expected_mod)
    try:
        check.verify_profile(prof, target, cout, csrc, env, aeb, leanbin,
                             stop_after=expected_mod, core_fault=fault)
    except check.LeanFailure as failure:
        evidence = proof_error(failure, expected_mod)
        obj = cout / prof / 'obj'
        ready = all((obj / (m + '.olean')).is_file() for m in (*generated, *proofs[:-1]))
        if not evidence or not ready or (obj / (expected_mod + '.olean')).exists():
            raise AssertionError(f'{name}: expected a proof error in {expected_mod}; see {cout / prof}') from failure
        if name in INPUT_GOALS:
            require_input_goal(name, evidence, failure.output)
        if ctrl in OUTPUT_CONTROLS or name in STRICT_GOALS:
            require_strict_goal(name, failure.output)
        if ctrl in serial_cases(target):
            require_serial_goal(name, target, failure.output)
        if ctrl in LINE_CONTROLS or ctrl in PARSE_CONTROLS or ctrl in DECODE_CONTROLS:
            require_line_goal(name, failure.output)
    else:
        raise AssertionError(f'{name}: survived in {expected_mod}')

    def funs(root, m):
        text = (root / prof / 'gen' / (m + '.lean')).read_text()
        return re.sub(r'/-.*?-/', '', text, flags=re.S)

    if 'Api/Funs' in generated:
        generated.add('Api/Digest')
    # The generated decision-tree proof must pass for the changed program too.
    # Changes to that proof alone can never count for a Rust fault.
    generated.difference_update(('Manifest/FlowCheck', 'Parse/FlowCheck', 'Decode/Plan'))
    changed = {m for m in generated if spaced(funs(cout, m)) != spaced(funs(baseline, m))}
    assert changed == {expected_change}, f'{name}: unexpected translated changes: {changed}'
    elapsed = round(time.monotonic() - t0, 2)
    print(f'[control] PASS {name} ({prof}) -> {evidence} ({elapsed}s)', flush=True)
    return {'name': name, 'profile': prof, 'rejected_in': expected_mod, 'rc': 1,
            'diagnostic': evidence, 'seconds': elapsed, 'changed': expected_change,
            'changed_sha256': check.sha256(funs(cout, expected_change).encode()).hexdigest()}


def check_baseline(path: Path, target: str) -> str:
    info = json.loads((path / 'summary.json').read_bytes())
    assert info['target'] == target and info['spec_sha256'] == check.SPEC_SHA256
    assert info['input_sha256'] == check.input_digest(), 'baseline out of date; rerun check.py'
    assert info['profile_delta'] == check.check_profile_delta(path / 'dev', path / 'release', target)
    assert info['core_delta'] == check.locked.profile_delta(path / 'dev/gen', path / 'release/gen', target)
    assert info['manifest_delta'] == check.manifest.profile_delta(path / 'dev/gen/Manifest', path / 'release/gen/Manifest')
    assert info['parser_delta'] == check.parse_line.profile_delta(path / 'dev/gen/Parse', path / 'release/gen/Parse')
    assert info['decoder_delta'] == check.decode.profile_delta(path / 'dev/gen/Decode', path / 'release/gen/Decode')
    for prof in ('dev', 'release'):
        data = info['profiles'][prof]
        assert data['target'] == target and data['profile'] == prof
        assert tuple(data['certificate']['claims']) == check.claims_for(target)
        assert set(data['certificate']['definitions']) == set(check.defs_for(target))
        assert data['funs_sha256'] == check.sha256((path / prof / 'gen/B3sum/Funs.lean').read_bytes()).hexdigest()
        assert data['types_sha256'] == check.sha256((path / prof / 'gen/B3sum/Types.lean').read_bytes()).hexdigest()
        assert data['external_templates'] == check.external_templates(path / prof / 'raw', target)
        check.locked.check_record(path / prof, ROOT, data, target, prof, Path(os.environ['CARGO_HOME']))
        check.manifest.check_record(path / prof, ROOT, data['manifest'], target, prof)
        assert data['manifest']['inputs'].items() <= data['inputs'].items()
        check.parse_line.check_record(path / prof, ROOT, data['parser'], target, prof)
        assert data['parser']['inputs'].items() <= data['inputs'].items()
        assert data['constructor'] == check.parse_line.match_library(path / prof, data['core']['package']['index'])
        check.decode.check_record(path / prof, ROOT, data['decoder'], target, prof)
        assert data['decoder']['inputs'].items() <= data['parser']['inputs'].items()
        packets = (path / prof / 'packets.log').read_bytes()
        assert data['examples']['packet_sha256'] == check.sha256(packets).hexdigest()
        assert len(list(check.examples.escape_vectors(packets.decode()))) == 204
        events = (path / prof / 'escapes.json').read_bytes()
        assert data['examples']['escape_sha256'] == check.sha256(events).hexdigest()
        assert data['examples']['escape_runs'] == len(json.loads(events)) == 10
        transcript = (path / prof / 'parse.json').read_bytes()
        wire = (path / prof / 'grammar.log').read_bytes()
        assert data['examples']['parse_sha256'] == check.sha256(transcript).hexdigest()
        assert data['examples']['wire_sha256'] == check.sha256(wire).hexdigest()
        assert data['examples']['parse_rows'] == len(json.loads(transcript)) == 100
        records = (path / prof / 'records.json').read_bytes()
        assert data['examples']['record_sha256'] == check.sha256(records).hexdigest()
        assert data['examples']['record_rows'] == len(json.loads(records)) == 13
        for key, file in [('raw_sha256', 'b3sum.llbc'), ('adapted_sha256', 'adapted/b3sum.llbc')]:
            assert data['output_lower'][key] == check.sha256((path / prof / file).read_bytes()).hexdigest(), file
        cert = data['certificate']
        assert set(cert['checkers']) == set(check.certificate.CHECKERS)
        assert cert['sha256'] == check.sha256((path / prof / 'proof.ndjson').read_bytes()).hexdigest()
    return info['input_sha256']


def run_cases(work_root: Path, target: str, env: dict, aeb: Path, leanbin: Path,
              baseline: Path, jobs: int, discard: bool) -> list[dict]:
    results = []
    cases = cases_for(target)
    queue = iter(cases)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = {}
        while len(results) < len(cases):
            while len(pending) < jobs and (case := next(queue, None)) is not None:
                f = pool.submit(run_control, case, target, work_root, env, aeb, leanbin, baseline)
                pending[f] = case[0]
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for f in done:
                name = pending.pop(f)
                result = f.result()
                assert result['name'] == name
                results.append(result)
                if discard:
                    # Preserve the actual rejection log, even when a new
                    # workspace is discarded before the next job starts.
                    src = work_root / name / 'out' / result['profile'] / (result['rejected_in'].replace('/', '.') + '.log')
                    with (work_root / (name + '.log')).open('xb') as dst:
                        dst.write(src.read_bytes())
                    shutil.rmtree(work_root / name)
    results.sort(key=lambda r: [c[0] for c in cases].index(r['name']))
    assert [r['name'] for r in results] == [c[0] for c in cases]
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out_dir', type=Path, nargs='?')
    parser.add_argument('--target', default=check.default_target())
    parser.add_argument('--baseline', type=Path, help='reuse a matching successful check.py run')
    parser.add_argument('--jobs', type=int, default=min(4, max(1, (os.cpu_count() or 2) // 2)))
    parser.add_argument('--discard', action='store_true', help='discard successful case workspaces')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    work_root = fresh_dir(args.out_dir, 'b3sum-controls-')
    print(f'[b3sum-controls] artifacts: {work_root}', flush=True)
    target = args.target
    aeb = Path(os.environ['AEB']).resolve()
    leanbin = Path(os.environ['LEANBIN']).resolve()
    env = dict(os.environ)
    check.pinned(env, aeb, leanbin)
    baseline = args.baseline
    if baseline is None:
        baseline = work_root / 'check'
        subprocess.run([sys.executable, '-I', '-B', '-u', str(VER / 'check.py'), str(baseline), '--target', target],
                       cwd=ROOT, env=env, check=True)
    baseline = outside_repo(baseline)
    inputs = check_baseline(baseline, target)
    t0 = time.monotonic()
    results = run_cases(work_root, target, env, aeb, leanbin, baseline, args.jobs, args.discard)
    assert check.input_digest() == inputs, 'verification inputs changed during controls'
    summary = {
        'target': target,
        'input_sha256': inputs,
        'total': len(results),
        'seconds': round(time.monotonic() - t0, 2),
        'controls': results,
    }
    (work_root / 'controls_summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(f'[b3sum-controls] PASS: {len(results)}/{len(cases_for(target))} planted faults rejected cleanly in {summary["seconds"]}s')


if __name__ == '__main__':
    main()
