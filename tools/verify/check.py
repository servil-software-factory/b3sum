"""Extract unmodified b3sum with Charon and Aeneas, check the C2SP, output,
XOF, input, framing, parser, escape, verdict, ordering and Bao proofs, and replay the exported
certificate with leanchecker and leanchecker-paranoid in both Cargo profiles.

Run from the repository root:
    python3 tools/verify/check.py [OUTPUT_DIR]
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
VER = ROOT / 'tools' / 'verify'
sys.path.insert(0, str(VER))
import certificate
import decode
import examples
import locked
import manifest
import output_lower
import parse_line
from run import fresh_dir

RUST = '739adecd444342128b4ef32cbbd8352856cb1651'
CHARON = '0.1.341'
AENEAS = 'nightly-2026.12.12-b89ab1e'
LEAN = '611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9'
SPEC_SHA256 = 'ef233d0586e1ba85ea3634be9fefb6721937504579ec50d73b47f300d092fd65'
NS = 'b3sum_api'

START_FROM = (
    'crate::output::is_terminal_hazard',
    'crate::output::OutBuf::wrote_any',
    'crate::output::OutBuf::is_line_flushed',
    'crate::output::OutBuf::is_poisoned',
    'crate::output::OutBuf::finish_line',
    'crate::output::OutBuf::write_bytes',
    'crate::output::OutBuf::flush',
    'crate::output::write_hash_text',
    'crate::output::for_each_output_block',
    'crate::check::hex_half_byte',
    'crate::check::is_stdin_role',
    'crate::check::ParsedCheckLine::display_str',
    'crate::check::emit_checked_result',
    'crate::hash_slice_32',
    'crate::update',
    'crate::Args::is_standard_32',
    'crate::Args::check',
    'crate::Args::output_format',
    'crate::Args::len',
    'crate::Args::seek',
    'crate::Args::quiet',
    'crate::OrderedCollector::new',
    'crate::OrderedCollector::insert_and_drain',
    'crate::OrderedCollector::finish',
    'crate::args::reject_duplicate',
    'crate::args::is_option_like',
    'crate::win_glob::is_ws',
    'crate::win_glob::fold_ascii_u16',
    'crate::outboard::value',
    'crate::outboard::node',
    'crate::outboard::finish_tree',
    'crate::fill',
    'crate::file_end::finish_positioned_hash',
)
OUTPUT_ROOTS = (
    'crate::output::OutBuf::check_poison', 'crate::output::write_all_with',
    'crate::output::write_all_stdout', 'crate::output::encode_hex_stack',
    'crate::output::filepath_to_string', 'crate::output::write_formatted_line', 'crate::output::print_hash_output',
)

LINUX_ROOTS = ('crate::file_end::cached_then_plain', 'crate::file_end::hash_small_sequential')

OPAQUE = (
    'crate::use_pool_for',
    'crate::min_packet_read_len',
    'crate::file_end::read_capped_with',
    'crate::file_end::pread_at',
    'crate::update_from_counted',
    'crate::output::escape_terminal_text',
    'crate::err::_::fmt',
    'std::io::error::Error',
    'alloc::io::error::_',
    'core::fmt::_',
    'alloc::fmt::_',
    'blake3_servil::_',
    'blake3_servil_core::_',
)

MODULES = ('Contract', 'Dispatch', 'Verdict', 'Hex', 'Layout', 'Output', 'Check', 'Order', 'Outboard',
           'Window', 'Emission', 'Buffered', 'Packet', 'ReadTrace', 'Fill', 'ReadBack',
           'Capped', 'Promote', 'FileResult', 'Writes', 'WriteTrace', 'Stdout', 'Printer',
           'Receipt', 'Drain', 'Delivery', 'FileOutput', *locked.PROOFS, *manifest.PROOFS,
           *parse_line.PROOFS, *decode.PROOFS, 'Claims')
APP = ('B3sum/TypesExternal', 'B3sum/Types', 'B3sum/FunsExternal', 'B3sum/Funs')
GENERATED = (APP, locked.API, locked.POOL, manifest.FLOW, manifest.API, parse_line.FLOW, parse_line.API,
             decode.FLOW, decode.API)
LINUX_MODULES = ('LinuxRead', 'LinuxEof', 'LinuxClaims')

CLAIMS = (
    'B3sumVerify.runtime_consistent',
    'B3sumVerify.args_output_format_exact',
    'B3sumVerify.args_len_exact',
    'B3sumVerify.args_quiet_exact',
    'B3sumVerify.args_is_standard_32_exact',
    'B3sumVerify.args_check_exact',
    'B3sumVerify.args_seek_exact',
    'B3sumVerify.hash_on_choice',
    'B3sumVerify.hash_slice_32_c2sp',
    'B3sumVerify.update_c2sp',
    'B3sumVerify.streaming_update_split_c2sp',
    'B3sumVerify.is_terminal_hazard_exact',
    'B3sumVerify.ascii_printable_safe',
    'B3sumVerify.outbuf_accessors_exact',
    'B3sumVerify.outbuf_poisoned_refuses_flush',
    'B3sumVerify.outbuf_poisoned_refuses_write',
    'B3sumVerify.outbuf_flush_ok',
    'B3sumVerify.outbuf_flush_err_poisons',
    'B3sumVerify.outbuf_write_bytes_buffered',
    'B3sumVerify.outbuf_write_bytes_flush_and_buffer',
    'B3sumVerify.outbuf_write_bytes_flush_err_poisons',
    'B3sumVerify.outbuf_write_bytes_oversized_direct_ok',
    'B3sumVerify.outbuf_write_bytes_oversized_direct_err_poisons',
    'B3sumVerify.outbuf_finish_line_exact',
    'B3sumVerify.write_hash_text_c2sp',
    'B3sumVerify.report_verdict',
    'B3sumVerify.report_error_never_true',
    'B3sumVerify.report_true_iff',
    'B3sumVerify.quiet_accept_exact',
    'B3sumVerify.hash_report_c2sp',
    'B3sumVerify.xof_digest',
    'B3sumVerify.xof_length',
    'B3sumVerify.xof_prefix',
    'B3sumVerify.window_split',
    'B3sumVerify.reader_consistent',
    'B3sumVerify.chunks_flatten',
    'B3sumVerify.chunk_sizes',
    'B3sumVerify.emit_step',
    'B3sumVerify.emit_zero',
    'B3sumVerify.emit_blocks_exact',
    'B3sumVerify.emit_blocks_c2sp',
    'B3sumVerify.emit_blocks_error',
    'B3sumVerify.emit_buffered_c2sp',
    'B3sumVerify.emit_poisoned',
    'B3sumVerify.hex_half_byte_exact',
    'B3sumVerify.check_is_stdin_role_exact',
    'B3sumVerify.parsed_check_line_display_escaped',
    'B3sumVerify.parsed_check_line_display_plain',
    'B3sumVerify.emit_checked_result_match_quiet',
    'B3sumVerify.emit_checked_result_match_verbose',
    'B3sumVerify.emit_checked_result_mismatch',
    'B3sumVerify.emit_checked_result_err_never_accepts',
    'B3sumVerify.end_to_end_hash_and_check_c2sp',
    'B3sumVerify.ordered_collector_drain_ordered',
    'B3sumVerify.ordered_collector_insert_and_drain_exact',
    'B3sumVerify.ordered_collector_stops_on_false',
    'B3sumVerify.ordered_collector_finish_ok',
    'B3sumVerify.ordered_collector_finish_incomplete_panics',
    'B3sumVerify.args_reject_duplicate_exact',
    'B3sumVerify.args_is_option_like_exact',
    'B3sumVerify.win_glob_is_ws_exact',
    'B3sumVerify.win_glob_fold_ascii_u16_exact',
    'B3sumVerify.win_glob_fold_ascii_u16_idempotent',
    'B3sumVerify.outboard_value_whole',
    'B3sumVerify.outboard_value_last',
    'B3sumVerify.bao_preorder_length',
    'B3sumVerify.outboard_node_base',
    'B3sumVerify.outboard_node_eq_bao_preorder',
    'B3sumVerify.outboard_finish_tree_exact',
    'B3sumVerify.outboard_finish_tree_single_pair',
    'B3sumVerify.update_on_choice',
    'B3sumVerify.Packet.pause',
    'B3sumVerify.Packet.request',
    'B3sumVerify.Packet.Reads.account',
    'B3sumVerify.Packet.safe',
    'B3sumVerify.Packet.success',
    'B3sumVerify.Packet.eof_observed',
    'B3sumVerify.Packet.error_observed',
    'B3sumVerify.Packet.of_reads',
    'B3sumVerify.Packet.exact_reads',
    'B3sumVerify.Packet.empty',
    'B3sumVerify.Packet.retry_eof',
    'B3sumVerify.Packet.packet_tail',
    'B3sumVerify.Input.positioned',
    'B3sumVerify.Input.fallback',
    'B3sumVerify.Input.partial_error',
    'B3sumVerify.Input.read_error',
    'B3sumVerify.Input.after_read',
    'B3sumVerify.Input.memory',
    'B3sumVerify.Input.more_error',
    'B3sumVerify.Input.promoted',
    'B3sumVerify.Input.pread',
    'B3sumVerify.Input.finish',
    'B3sumVerify.Input.partial_never_matches',
    'B3sumVerify.Input.reported',
    'B3sumVerify.Input.possible',
    'B3sumVerify.Hex.alphabet',
    'B3sumVerify.Hex.split_byte',
    'B3sumVerify.Hex.step',
    'B3sumVerify.Hex.encoded',
    'B3sumVerify.check_poison_exact',
    'B3sumVerify.hex_request',
    'B3sumVerify.Writes.Trace.account',
    'B3sumVerify.Writes.Trace.last',
    'B3sumVerify.Writes.empty',
    'B3sumVerify.Writes.request',
    'B3sumVerify.Writes.exact_writes',
    'B3sumVerify.Writes.returned',
    'B3sumVerify.Writes.completes',
    'B3sumVerify.Stdout.descriptor',
    'B3sumVerify.Stdout.nonnegative',
    'B3sumVerify.Stdout.exact_stdout',
    'B3sumVerify.Stdout.writes_all',
    'B3sumVerify.Stdout.flush',
    'B3sumVerify.Stdout.failure',
    'B3sumVerify.Layout.filepath',
    'B3sumVerify.Layout.layout',
    'B3sumVerify.Layout.formatted',
    'B3sumVerify.Layout.print',
    'B3sumVerify.Layout.hash_record',
    'B3sumVerify.Layout.queued',
    'B3sumVerify.Delivery.Reports.account',
    'B3sumVerify.Delivery.Reports.full',
    'B3sumVerify.Delivery.close_put',
    'B3sumVerify.Delivery.collect',
    'B3sumVerify.Delivery.fatal',
    'B3sumVerify.Delivery.successful',
    'B3sumVerify.Delivery.hash_to_stdout',
    'B3sumVerify.Input.printed',
    'B3sumVerify.Input.printable',
    *locked.CLAIMS, *manifest.CLAIMS, *parse_line.CLAIMS, *decode.CLAIMS,
)
LINUX_CLAIMS = (
    'B3sumVerify.Cache.full',
    'B3sumVerify.Cache.negative',
    'B3sumVerify.Cache.blocking_error',
    'B3sumVerify.Cache.zero',
    'B3sumVerify.Cache.wait_after_probe',
    'B3sumVerify.Cache.positive',
    'B3sumVerify.Cache.eof',
    'B3sumVerify.Input.small',
)

DEFINITIONS = (
    'b3sum_api.Args.is_standard_32',
    'b3sum_api.Args.check',
    'b3sum_api.Args.output_format',
    'b3sum_api.Args.len',
    'b3sum_api.Args.seek',
    'b3sum_api.Args.quiet',
    'b3sum_api.hash_slice_32',
    'b3sum_api.update',
    'b3sum_api.output.is_terminal_hazard',
    'b3sum_api.output.OutBuf.impl.wrote_any',
    'b3sum_api.output.OutBuf.is_line_flushed',
    'b3sum_api.output.OutBuf.is_poisoned',
    'b3sum_api.output.OutBuf.finish_line',
    'b3sum_api.output.OutBuf.write_bytes',
    'b3sum_api.output.OutBuf.flush',
    'b3sum_api.output.OUT_BUF_CAP',
    'b3sum_api.output.write_hash_text',
    'b3sum_api.output.for_each_output_block',
    'b3sum_api.output.for_each_output_block_loop',
    'b3sum_api.output.for_each_output_block_loop.body',
    'b3sum_api.check.hex_half_byte',
    'b3sum_api.check.is_stdin_role',
    'b3sum_api.check.ParsedCheckLine.display_str',
    'b3sum_api.check.emit_checked_result',
    'b3sum_api.OrderedCollector.insert_and_drain',
    'b3sum_api.OrderedCollector.insert_and_drain_loop',
    'b3sum_api.OrderedCollector.insert_and_drain_loop.body',
    'b3sum_api.OrderedCollector.finish',
    'b3sum_api.args.reject_duplicate',
    'b3sum_api.args.is_option_like',
    'b3sum_api.win_glob.is_ws',
    'b3sum_api.win_glob.fold_ascii_u16',
    'b3sum_api.outboard.value',
    'b3sum_api.outboard.node',
    'b3sum_api.outboard.finish_tree',
    'b3sum_api.outboard.finish_tree_loop',
    'b3sum_api.outboard.finish_tree_loop.body',
    'Blake3.output',
    'Blake3.blake3',
    'B3sumVerify.window',
    'B3sumVerify.chunks',
    'B3sumVerify.deliver',
    'b3sum_api.fill',
    'b3sum_api.fill_loop',
    'b3sum_api.fill_loop.body',
    'b3sum_api.file_end.SMALL_MEM_CAP',
    'b3sum_api.file_end.read_sequential_capped',
    'b3sum_api.file_end.pread_rest_capped',
    'b3sum_api.file_end.PreadReader.new',
    'b3sum_api.file_end.PreadReader.Insts.AllocIoReadRead.read',
    'b3sum_api.file_end.finish_hash_streaming_from_prefix',
    'b3sum_api.file_end.finish_capped',
    'b3sum_api.file_end.finish_positioned_hash',
    'b3sum_api.file_end.read_capped_with',
    'b3sum_api.file_end.pread_at',
    'b3sum_api.update_from_counted',
    'B3sumVerify.Packet.Room',
    'B3sumVerify.Packet.floorSize',
    'B3sumVerify.Packet.Post',
    'B3sumVerify.Input.More',
    'B3sumVerify.Input.Correct',
    'B3sumVerify.Input.report',
    'B3sumVerify.Input.Suffix',
    'b3sum_api.output.OutBuf.check_poison',
    'b3sum_api.output.write_all_with',
    'b3sum_api.output.write_all_with_loop',
    'b3sum_api.output.write_all_with_loop.body',
    'b3sum_api.output.write_all_stdout',
    'b3sum_api.output.write_all_stdout.closure.Insts.CoreOpsFunctionFnMutTupleShared1SliceU8ResultUsizeError.call_mut',
    'b3sum_api.output.encode_hex_stack',
    'b3sum_api.output.encode_hex_stack_loop',
    'b3sum_api.output.encode_hex_stack_loop.body',
    'b3sum_api.output.encode_hex_stack.HEX',
    'b3sum_api.output.filepath_to_string',
    'b3sum_api.output.write_formatted_line',
    'b3sum_api.output.print_hash_output',
    'b3sum_api.output.print_hash_output.closure.Insts.CoreOpsFunctionFnOnceTupleMut5OutBufResultTupleError.call_once',
    'b3sum_api.libc.unix.write',
    'b3sum_api.core.slice.Slice.as_ptr',
    'b3sum_api.core.ptr.const_ptr.RawPtrConstT.cast',
    'b3sum_api.alloc.io.error.Error.new',
    'B3sumVerify.c2spDigest',
    'B3sumVerify.encodeHex',
    'B3sumVerify.Stdout.call',
    'B3sumVerify.Layout.Visible',
    'B3sumVerify.Layout.record',
    'B3sumVerify.Layout.put',
    'B3sumVerify.Delivery.Receipt',
    'B3sumVerify.Delivery.Settles',
    'B3sumVerify.Delivery.emit',
    *locked.DEFINITIONS, *manifest.DEFINITIONS, *parse_line.DEFINITIONS, *decode.DEFINITIONS,
)
LINUX_DEFINITIONS = (
    'b3sum_api.file_end.cached_then_plain',
    'b3sum_api.file_end.cached_then_plain_loop',
    'b3sum_api.file_end.cached_then_plain_loop.body',
    'b3sum_api.file_end.hash_small_sequential',
    'b3sum_api.libc.unix.linux_like.linux.RWF_NOWAIT',
)

SIGNATURES = """import Claims
open Aeneas Aeneas.Std Result b3sum_api B3sumVerify

#check (DecodeFlow.checked : DecodeFlow.Preserved DecodeFlow.original DecodeFlow.adapted)
#check (Escape.shift : ∀ cp : U32, cp.val < 16^5 →
    ∃ z : U32, (cp <<< 4#i32 = ok z ∧ Std.lift (U32.wrapping_shl cp (IScalar.hcast .U32 4#i32)) = ok z) ∧
      z.val = 16 * cp.val)
#check (Escape.success : ∀ s t : String, Escape.Fits s → (decode_api.check.unescape s = ok (.Ok t) ↔ Escape.Reads s t))
#check (Escape.failure : ∀ s : String, Escape.Fits s →
    (decode_api.check.unescape s = ok (.Err (.Msg "Invalid backslash escape")) ↔ ¬ ∃ t, Escape.Reads s t))
#check (Escape.bounded : ∀ {s t}, Escape.Reads s t → t.utf8ByteSize ≤ s.utf8ByteSize)
#check (Escape.entry : ∀ (line : String) (r : Parse.Entry), Escape.Fits line →
    (@parse_api.check.parse_check_line ⟨decode_api.check.unescape⟩ line = ok (.Ok r) ↔ Escape.Record line r))
#check (Escape.label : ∀ (line : String) (r : Parse.Entry), Escape.Fits line →
    @parse_api.check.parse_check_line Escape.linked line = ok (.Ok r) →
    ∃ marked bsd s cr lf, ∃ sl : Str, Escape.Name marked s r ∧
      line = Parse.wire marked bsd r.expected_hash s ++ Parse.ending cr lf ∧
      r.file_path.utf8ByteSize ≤ s.utf8ByteSize ∧ Parse.printable (Parse.lead marked ++ s) ∧
      check.ParsedCheckLine.display_str (Parse.application r) = ok sl ∧
      sl.val.map byte = Escape.raw (Parse.lead marked ++ s))
#check (Escape.quiet : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls]
    [manifest_api.Services] {R : Type} {d : Line.Reader R} {unread : R → List U8},
    Line.Faithful d unread → Line.Ready d → ∀ start initial r (sl : Str) other,
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ x : S U8, pool_api.use_pool_for x.len = ok false →
    ∀ a : Args, a.command = .Check true → ∀ o last rest,
    (∃ next out, Escape.Compared d start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Escape.Record line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o)
#check (Escape.inverse : ∀ s : String, Escape.Reads (Escape.text s) s)
#check (Escape.distinct : ∀ {a b : String}, Escape.Fits (Escape.text a) → Escape.Fits (Escape.text b) →
    Escape.shownText a = Escape.shownText b → a = b)
#check (Escape.parseOutput : ∀ (bsd : Bool) (s : String) (h : Parse.Digest), Parse.valid s → s ≠ "" →
    Escape.Fits (Escape.text s) → @parse_api.check.parse_check_line Escape.linked (Escape.outputLine bsd s h) =
      ok (.Ok (Escape.original s h)))
#check (Escape.boundary : ∀ (bsd : Bool) (s : String) (h : Parse.Digest), Parse.valid s → ∀ tail,
    Line.frame (Escape.packet bsd s h ++ tail) = Escape.packet bsd s h ∧ Line.suffix (Escape.packet bsd s h ++ tail) = tail)
#check (Escape.recheck : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls] [manifest_api.Services]
    {R : Type} {d : Line.Reader R} {unread : R → List U8}, Line.Faithful d unread → Line.Ready d →
    ∀ start initial bsd (s : String) h, Parse.valid s → s ≠ "" → ∀ tail, unread start = Escape.packet bsd s h ++ tail →
    ∀ r (sl : Str) other, Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ x : S U8, pool_api.use_pool_for x.len = ok false →
    ∀ a : Args, a.command = .Check true → ∀ o last rest,
    (∃ next out, Escape.Compared d start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
      rest = tail ∧ Escape.cost bsd s ≤ 1048576 ∧ r = Escape.original s h ∧ sl.val.map byte = Escape.raw (Escape.shownText s) ∧
      h.val.map byte = c2spDigest mode x.val ∧ (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o)
#check (Escape.transfer : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls] (sender : B3sumRuntime),
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ x : S U8, pool_api.use_pool_for x.len = ok false →
    ∀ (a : Args) bsd (s : String) (v : Layout.Name), Parse.valid s → s ≠ "" →
    a.command = .Hash 32#u64 0#u64 (Escape.format bsd) → @Layout.Visible sender s v →
    v.escaped = Escape.marker s → v.text.val.map byte = Escape.raw (Escape.text s) →
    ∀ o : output.OutBuf, o.poisoned = false → o.buf.val.length ≤ 32768 →
    32768 + Escape.cost bsd s ≤ UScalar.max .Usize →
    ∃ h, Locked.run sender mode x = ok h ∧ h.val.map byte = c2spDigest mode x.val ∧
      Delivery.Settles o ((Escape.packet bsd s h).map byte) (Locked.printRun sender mode x s a o) ∧
      ∀ [client : actual_api.Machine] [pool_api.Replies] [FileCalls] [manifest_api.Services]
        {R : Type} {d : Line.Reader R} {view : R → List U8}, Line.Faithful d view → Line.Ready d →
      ∀ r initial tail, view r = Escape.packet bsd s h ++ tail → ∀ receiver : B3sumRuntime, Serial.Lower client →
      (∀ sl : Str, sl.val.map byte = Escape.raw (Escape.shownText s) → ∃ z, receiver.escape_terminal_text sl false = ok z) →
      ∀ y : S U8, pool_api.use_pool_for y.len = ok false → ∀ q : Args, q.command = .Check true →
      ∀ b, (∃ next out e sl last, Escape.Compared d r next initial out e sl receiver mode y q b last) ↔
        Escape.cost bsd s ≤ 1048576 ∧ c2spDigest mode x.val = c2spDigest mode y.val)

#check (ParseFlow.checked : ParseFlow.original.round = ParseFlow.factored.round ∧
    ParseFlow.factored.round.valid = true)
#check (Parse.grammar : ∀ [parse_api.Decoder] (line : String) (r : Parse.Entry),
    parse_api.check.parse_check_line line = ok (.Ok r) ↔ ∃ marked bsd s cr lf,
      Parse.names marked s r ∧ line = Parse.wire marked bsd r.expected_hash s ++ Parse.ending cr lf)
#check (Parse.plain : ∀ [parse_api.Decoder] (bsd cr lf : Bool) (s : String) (h : Parse.Digest),
    Parse.printable s → s ≠ "" → parse_api.check.parse_check_line (Parse.wire false bsd h s ++ Parse.ending cr lf) =
      ok (.Ok ⟨none,s,h⟩))
#check (Parse.framed : ∀ [parse_api.Decoder] [manifest_api.Services] {R : Type}
    {d : Line.Reader R} {unread : R → List U8}, Line.Faithful d unread → ∀ (r t : R) initial out {value} e,
    Line.standard d r initial = ok (.Ok value,out,t) →
    let xs := Line.frame (unread r)
    unread t = Line.suffix (unread r) ∧ (Parse.readAs value e ↔ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
      ∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Parse.Form line e))
#check (Parse.roundtrip : ∀ [parse_api.Decoder] (bsd : Bool) (v : Layout.Name) (s : String) r,
    s.toUTF8.data.toList = v.text.val.map byte → Parse.names v.escaped s r →
      ∃ line : String, line.toUTF8.data.toList = Layout.record (.Text (if bsd then .Bsd else .Gnu)) v
        (r.expected_hash.val.map byte) ∧ parse_api.check.parse_check_line line = ok (.Ok r))
#check (Parse.display : ∀ [parse_api.Decoder] (line : String) (r : Parse.Entry), line.toUTF8.size ≤ Usize.max →
    parse_api.check.parse_check_line line = ok (.Ok r) →
    ∃ marked bsd s cr lf, ∃ sl : Str, Parse.names marked s r ∧
      line = Parse.wire marked bsd r.expected_hash s ++ Parse.ending cr lf ∧ Parse.printable (Parse.lead marked ++ s) ∧
      check.ParsedCheckLine.display_str (Parse.application r) = ok sl ∧
      sl.val.map byte = (Parse.lead marked ++ s).toUTF8.data.toList)
#check (Parse.returned : ∀ [parse_api.Decoder] [actual_api.Machine] [pool_api.Replies] [files : FileCalls] line r,
    parse_api.check.parse_check_line line = ok (.Ok r) → ∀ other display res a o last b,
    @check.emit_checked_result (Locked.link other) files display r.expected_hash res a o = ok (.Ok b,last) →
      (b = true ↔ ∃ e, Parse.Form line e ∧ res = .Ok e.expected_hash))
#check (Parse.verdict : ∀ [parse_api.Decoder] [m : actual_api.Machine] [pool_api.Replies] [FileCalls] line r,
    parse_api.check.parse_check_line line = ok (.Ok r) → ∀ other, Serial.Lower m → ∀ mode, Locked.Fits mode →
    ∀ (x : S U8), pool_api.use_pool_for x.len = ok false → ∀ display a o last b,
    Locked.checkRun other mode x display r.expected_hash a o = ok (.Ok b,last) →
      (b = true ↔ ∃ e, Parse.Form line e ∧ e.expected_hash.val.map byte = c2spDigest mode x.val))

#check (Parse.quiet : ∀ [parse_api.Decoder] [m : actual_api.Machine] [pool_api.Replies] [FileCalls]
    [manifest_api.Services] {R : Type} {d : Line.Reader R} {unread : R → List U8},
    Line.Faithful d unread → Line.Ready d → ∀ start initial r (sl : Str) other,
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ x : S U8, pool_api.use_pool_for x.len = ok false →
    ∀ a : Args, a.command = .Check true → ∀ o last rest,
    (∃ next out, Parse.Passed d start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Parse.Form line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o)

#check (Launch.first : ∀ (m : actual_api.Machine) (pid : I32) (before now : U8) (claim : Result Unit)
    (checks : Result (actual_api.Arch × Usize)) (v : U16) (complete : Result Unit),
    @actual_api.initialize {m with startup := Launch.cold pid before now claim checks v complete} = (do
      claim
      let result ← checks
      if Launch.slot now (actual_api.tag result.1) = v then complete else fail .assertionFailure))
#check (Launch.too_early : ∀ (m : actual_api.Machine) (hi : U8) (x : S U8),
    m.startup.read ⟨0#u16⟩ .Relaxed = ok (Launch.slot hi 0#u8) → @actual_api.convenience.hash m x = fail .panic)
#check (Serial.local_turn : ∀ [actual_api.Machine] (p : actual_api.Arch),
    actual_api.platform.Sme2Turn.take p false = ok (actual_api.turn p))
#check (Locked.short_digest : ∀ [m : actual_api.Machine] [pool : pool_api.Replies] (other : B3sumRuntime),
    Serial.Single m → ∀ (pid : I32) (before now : U8) (checks : Result (actual_api.Arch × Usize)) (seen : U16)
    (mode : Locked.Mode), Locked.ShortFits mode → ∀ (x : S U8), x.val.length ≤ 1024 →
    ∀ (w : Usize), pool.width = ok w →
    ∃ result, Launch.afterInit m pid before now checks seen (fun h => @Locked.run h pool other mode x) =
      Launch.gate now checks seen (fun _ => ok result) ∧ result.val.map byte = c2spDigest mode x.val)
#check (Parse.short_quiet : ∀ [parse_api.Decoder] [m : actual_api.Machine] [pool_api.Replies] [FileCalls]
    [manifest_api.Services] {R : Type} {d : Line.Reader R} {unread : R → List U8},
    Line.Faithful d unread → Line.Ready d → ∀ start initial r (sl : Str) other,
    Serial.Single m → ∀ (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Locked.Mode), Locked.ShortFits mode → ∀ x : S U8, x.val.length ≤ 1024 →
    ∀ w : Usize, pool_api.Replies.width = ok w →
    ∀ a : Args, a.command = .Check true → ∀ o last rest,
    (∃ next out, Parse.ShortPassed pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        d start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Parse.Form line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o)

#check (Escape.short_quiet : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls]
    [manifest_api.Services] {R : Type} {buf : Line.Reader R} {unread : R → List U8},
    Line.Faithful buf unread → Line.Ready buf → ∀ start initial r (sl : Str) other,
    Serial.Single m → ∀ (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Locked.Mode), Locked.ShortFits mode → ∀ x : S U8, x.val.length ≤ 1024 →
    ∀ w : Usize, pool_api.Replies.width = ok w →
    ∀ a : Args, a.command = .Check true → ∀ o last rest,
    (∃ next out, Escape.ShortCompared pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Escape.Record line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o)
#check (Escape.short_transfer : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls]
    (sender : B3sumRuntime), Serial.Single m → ∀ (pid : I32) (before now : U8)
    (p : actual_api.Arch) (count : Usize) (mode : Locked.Mode), Locked.ShortFits mode →
    ∀ x : S U8, x.val.length ≤ 1024 → ∀ w : Usize, pool_api.Replies.width = ok w →
    ∀ (a : Args) bsd (s : String) (v : Layout.Name), Parse.valid s → s ≠ "" →
    a.command = .Hash 32#u64 0#u64 (Escape.format bsd) →
    @Layout.Visible sender s v → v.escaped = Escape.marker s →
    v.text.val.map byte = Escape.raw (Escape.text s) →
    ∀ o : Layout.Buf, o.poisoned = false → o.buf.val.length ≤ 32768 →
    32768 + Escape.cost bsd s ≤ UScalar.max .Usize →
    ∃ h, Launch.afterInit m pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        (fun m' => @Locked.run m' _ sender mode x) = ok h ∧
      h.val.map byte = c2spDigest mode x.val ∧
      Delivery.Settles o ((Escape.packet bsd s h).map byte)
        (Locked.shortPrintRun sender pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
          mode x s a o) ∧
      ∀ [client : actual_api.Machine] [workers : pool_api.Replies] [FileCalls] [manifest_api.Services]
        {R : Type} {d : Line.Reader R} {view : R → List U8},
      Line.Faithful d view → Line.Ready d → ∀ r initial tail, view r = Escape.packet bsd s h ++ tail →
      ∀ receiver : B3sumRuntime, Serial.Single client →
      ∀ (pid' : I32) (before' now' : U8) (p' : actual_api.Arch) (count' : Usize) (w' : Usize),
      workers.width = ok w' →
      (∀ sl : Str, sl.val.map byte = Escape.raw (Escape.shownText s) →
        ∃ z, receiver.escape_terminal_text sl false = ok z) →
      ∀ y : S U8, y.val.length ≤ 1024 → ∀ q : Args, q.command = .Check true →
      ∀ b, (∃ next out e sl last,
        Escape.ShortCompared pid' before' now' (ok (p', count')) (Launch.slot now' (actual_api.tag p'))
          d r next initial out e sl receiver mode y q b last) ↔
        Escape.cost bsd s ≤ 1048576 ∧ c2spDigest mode x.val = c2spDigest mode y.val)

#check (LineFlow.checked : LineFlow.original.round = LineFlow.factored.round ∧
    LineFlow.factored.round.valid = true)
#check (Line.limit : manifest_api.check.MAX_CHECK_LINE_BYTES = ok 1048576#usize)
#check (Line.exact : ∀ [manifest_api.Services] {R : Type} (d : Line.Reader R) (m : Usize)
    (r t : R) (initial out : Line.Buffer) (z : Line.Answer),
    manifest_api.check.read_check_line_bounded d r initial m = ok (z,out,t) ↔
    ∃ parts why, Line.History d r t parts why ∧ out.val = Line.keep m.val parts ∧ z = why.answer m parts.flatten)
#check (Line.at_limit : ∀ [manifest_api.Services] {R : Type} {d : Line.Reader R} {unread : R → List U8},
    Line.Faithful d unread → ∀ (r t : R) (initial out : Line.Buffer) {value},
    Line.standard d r initial = ok (.Ok value,out,t) →
    let xs := Line.frame (unread r)
    unread t = Line.suffix (unread r) ∧ out.val.length ≤ 1048576 ∧ (value = none ↔ unread r = []) ∧
      (1048576 < xs.length → core.result.Result.Ok value = Line.tooLong) ∧
      (xs.length ≤ 1048576 → out.val = xs) ∧
      (xs.length ≤ 1048576 → xs ≠ [] → ¬(manifest_api.encoded xs).IsValidUTF8 →
        core.result.Result.Ok value = Line.invalid) ∧
      (∀ s : Str, value = some (.Ok s) ↔ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
        (manifest_api.encoded xs).IsValidUTF8 ∧ (s : Slice U8).val = xs))
#check (Line.resumes : ∀ [manifest_api.Services] {R : Type} {d : Line.Reader R} {unread : R → List U8},
    Line.Faithful d unread → Line.Ready d → ∀ (r : R) (initial : Line.Buffer) (m : Usize) (front rest : List U8),
    unread r = front ++ 10#u8 :: rest → 10#u8 ∉ front → m.val < front.length + 1 →
    ∃ u t v z, manifest_api.check.read_check_line_bounded d r initial m = ok (Line.tooLong,u,t) ∧
      u.val.length ≤ m.val ∧ unread t = rest ∧
      manifest_api.check.read_check_line_bounded d t u m = ok (Line.bounded m (Line.frame rest),v,z) ∧
      unread z = Line.suffix rest)
#check (Line.arbitrary_chunks : ∀ [manifest_api.Services] (xs : List U8) (initial : Line.Buffer)
    (m width : Usize), 0 < width.val → ∃ out,
    manifest_api.check.read_check_line_bounded (Line.chunks width) xs initial m =
      ok (Line.bounded m (Line.frame xs),out,Line.suffix xs) ∧ out.val.length ≤ m.val)

#check (CoreDigest.equal : ∀ x y : actual_api.Hash,
    actual_api.Hash.Insts.CoreCmpPartialEqHash.eq x y = ok (decide (x = y)))
#check (Serial.consistent : ∀ p, Serial.Lower (Serial.reference p) ∧
    @actual_api.platform.Platform.detect (Serial.reference p) = ok p)
#check (Serial.hash_with : ∀ [m : actual_api.Machine], Serial.Lower m →
    ∀ (mode : actual_api.Mode) (x : S U8), ∃ h,
      actual_api.convenience.hash_with mode x = ok h ∧ h.val.map byte =
        (Blake3.blake3 (Serial.modeDomain mode).key (Serial.modeDomain mode).mode (bytes x.val) 32).data.toList)
#check (Locked.no_pool : ∀ [m : actual_api.Machine] [pool : pool_api.Replies] (other : B3sumRuntime),
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ (x : S U8) (w : Usize),
      pool.width = ok w → (x.val.length < 524288 ∨ w = 1#usize) →
      ∃ d, Locked.run other mode x = ok d ∧ d.val.map byte = c2spDigest mode x.val)
#check (Locked.returned : ∀ [actual_api.Machine] [pool_api.Replies] [files : FileCalls]
    (other : B3sumRuntime) display expected res a o last b,
    @check.emit_checked_result (Locked.link other) files display expected res a o = ok (.Ok b,last) →
      (b = true ↔ res = .Ok expected))
#check (Locked.verdict : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls] (other : B3sumRuntime),
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ x, pool_api.use_pool_for (Slice.len x) = ok false →
      ∀ display expected a o last b, Locked.checkRun other mode x display expected a o = ok (.Ok b,last) →
        (b = true ↔ expected.val.map byte = c2spDigest mode x.val))
#check (Locked.stdout : ∀ [m : actual_api.Machine] [pool_api.Replies] [FileCalls] (other : B3sumRuntime),
    Serial.Lower m → ∀ mode, Locked.Fits mode → ∀ (x : S U8), pool_api.use_pool_for x.len = ok false →
      ∀ (a : Args) (len : U64) fmt p v, a.command = .Hash len 0#u64 fmt → len.val ≤ 32 →
        (Layout.named fmt → @Layout.Visible other p v) →
        ∀ o : output.OutBuf, o.poisoned = false → o.buf.val.length ≤ 32768 →
        32768 + (Layout.record fmt v ((c2spDigest mode x.val).take len.val)).length ≤ UScalar.max .Usize →
        Args.is_standard_32 a = ok true ∧ Delivery.Settles o
          (Layout.record fmt v ((c2spDigest mode x.val).take len.val)) (Locked.printRun other mode x p a o))

#check (runtime_consistent :
    ∃ rt : B3sumRuntime, Blake3Contract rt ∧ HostContract rt)
#check (args_output_format_exact :
    ∀ [B3sumRuntime] (a : Args),
      (∀ len seek fmt, a.command = .Hash len seek fmt → Args.output_format a = ok fmt) ∧
      (∀ q, a.command = .Check q → Args.output_format a = fail .panic) ∧
      (∀ dir fmt, a.command = .Outboard dir fmt → Args.output_format a = ok (.Text fmt)))
#check (args_len_exact :
    ∀ [B3sumRuntime] (a : Args),
      (∀ len seek fmt, a.command = .Hash len seek fmt → Args.len a = ok len) ∧
      (∀ q, a.command = .Check q → ∃ r, Args.len a = ok r ∧ r.val = 32) ∧
      (∀ dir fmt, a.command = .Outboard dir fmt → ∃ r, Args.len a = ok r ∧ r.val = 32))
#check (args_quiet_exact :
    ∀ [B3sumRuntime] (a : Args),
      Args.quiet a = ok (match a.command with | .Check true => true | _ => false))
#check (hash_slice_32_c2sp :
    ∀ [rt : B3sumRuntime], Blake3Contract rt → HostContract rt →
      ∀ (mode : blake3_servil_core.Mode) (slice : S U8),
        ∃ h, hash_slice_32 mode slice = ok h ∧ h.val.map byte = c2spDigest mode slice.val)
#check (update_c2sp :
    ∀ [rt : B3sumRuntime], Blake3Contract rt → HostContract rt →
      ∀ (h : blake3_servil.wrappers.Hasher) (slice : S U8),
        h.data.length + slice.val.length < 2^64 → update h slice = ok ⟨h.mode, h.data ++ slice.val⟩)
#check (streaming_update_split_c2sp :
    ∀ [rt : B3sumRuntime], Blake3Contract rt → HostContract rt →
      ∀ (mode : blake3_servil_core.Mode) (hint : Option U64) (p1 p2 : S U8),
        p1.val.length + p2.val.length < 2^64 → ∃ out,
          (do let h0 ← blake3_servil.wrappers.Hasher.new mode hint
              let h1 ← update h0 p1
              let h2 ← update h1 p2
              blake3_servil.wrappers.Hasher.finalize h2) = ok out ∧
          out.val.map byte = c2spDigest mode (p1.val ++ p2.val))
#check (is_terminal_hazard_exact :
    ∀ [B3sumRuntime] (ch : Char),
      output.is_terminal_hazard ch = ok (isHazardCodePoint ch.toNat))
#check (outbuf_poisoned_refuses_flush :
    ∀ [FileCalls],
      ∀ (ob : output.OutBuf), ob.poisoned = true →
        ∃ e, output.OutBuf.flush ob = ok (.Err e, ob))
#check (outbuf_poisoned_refuses_write :
    ∀ [FileCalls],
      ∀ (ob : output.OutBuf), ob.poisoned = true → ∀ (data : S U8),
        ∃ e, output.OutBuf.write_bytes ob data = ok (.Err e, ob))
#check (write_hash_text_c2sp :
    ∀ [FileCalls] [rt : B3sumRuntime], Blake3Contract rt →
      ∀ (h : blake3_servil_core.Hash) (a : Args) (len seek : U64) (fmt : args.OutputFormat),
        a.command = .Hash len seek fmt → len.val ≤ 32 →
        ∀ (ob : output.OutBuf), ob.poisoned = false →
        ob.buf.val.length + 2 * len.val ≤ 32768 →
        ∃ ob', output.write_hash_text h a ob = ok (.Ok (), ob') ∧
          ob'.poisoned = false ∧
          ob'.buf.val.map byte = ob.buf.val.map byte ++ encodeHex ((h.val.map byte).take len.val))
#check (hex_half_byte_exact :
    ∀ [rt : B3sumRuntime], HostContract rt → ∀ (b : U8),
      (∀ n, decodeLowerHex b.val = some n →
        ∃ r : U8, check.hex_half_byte b = ok (.Ok r) ∧ r.val = n ∧ r.val < 16) ∧
      (decodeLowerHex b.val = none → ∃ e, check.hex_half_byte b = ok (.Err e)))
#check (end_to_end_hash_and_check_c2sp :
    ∀ [FileCalls] [rt : B3sumRuntime], Blake3Contract rt → HostContract rt →
      ∀ (mode : blake3_servil_core.Mode) (input : S U8)
        (display : Str) (expected : blake3_servil_core.Hash)
        (a : Args), a.command = .Check true →
        ∀ (out : output.OutBuf), out.poisoned = false → out.flush_each_line = false →
        (∃ s : Str, rt.escape_terminal_text display false = ok (.Borrowed s) ∧
          out.buf.val.length + s.val.length + 9 ≤ 32768) →
        ∃ (accepted : Bool) (out' : output.OutBuf),
          (do let found ← hash_slice_32 mode input
              check.emit_checked_result display expected (.Ok found) a out) = ok (.Ok accepted, out') ∧
          (accepted = true ↔ expected.val.map byte = c2spDigest mode input.val))
#check (report_error_never_true :
    ∀ [FileCalls] [B3sumRuntime] (d : Str) (expected : blake3_servil_core.Hash) (e : err.Error)
      (a : Args) (o last : output.OutBuf),
        check.emit_checked_result d expected (.Err e) a o ≠ ok (.Ok true, last))
#check (hash_report_c2sp :
    ∀ [FileCalls] [rt : B3sumRuntime], Blake3Contract rt →
      ∀ (mode : blake3_servil_core.Mode) (input : S U8) (d : Str) (expected : blake3_servil_core.Hash)
        (a : Args) (o last : output.OutBuf) (b : Bool),
        (do let found ← hash_slice_32 mode input
            check.emit_checked_result d expected (.Ok found) a o) = ok (.Ok b, last) →
        (b = true ↔ expected.val.map byte = c2spDigest mode input.val))
#check (reader_consistent : ∃ rt, Blake3Contract rt ∧ HostContract rt ∧ ReaderContract rt)
#check (emit_blocks_c2sp :
    ∀ {T : Type} [rt : B3sumRuntime], ReaderContract rt →
      ∀ (f : Emit T) (e : T) (cap : Usize), 0 < cap.val → ∀ (r : Reader) (len : U64),
        r.data.length < 2^64 → r.pos + len.val < 2^64 →
        let xs := chunks cap r len.val
        (output.for_each_output_block cap f r len e = ok (.Ok ()) ↔ ∃ stop, Sent f e xs stop) ∧
        xs.flatMap (fun s => s.val.map byte) = (xof r.mode r.data (r.pos + len.val)).drop r.pos)
#check (emit_blocks_error :
    ∀ {T : Type} [rt : B3sumRuntime], ReaderContract rt →
      ∀ (f : Emit T) (e : T) (cap : Usize), 0 < cap.val → ∀ (r : Reader) (len : U64),
        r.data.length < 2^64 → r.pos + len.val < 2^64 →
        ∀ (xs : List (S U8)) (x : S U8) (ys : List (S U8)) (s t : T) (err : core.io.error.Error),
          chunks cap r len.val = xs ++ x :: ys → Sent f e xs s → f.call_mut s x = ok (.Err err,t) →
          output.for_each_output_block cap f r len e = ok (.Err (.Io err)))
#check (Hex.encoded :
    ∀ src dst : S U8, dst.val.length = 2 * src.val.length →
      ∃ out, output.encode_hex_stack src dst = ok out ∧ out.val.length = dst.val.length ∧
        out.val.map byte = encodeHex (src.val.map byte))
#check (Writes.exact_writes :
    ∀ [FileCalls] {R : Type} (d : Writes.Write R) (s : R) (b : S U8) (w : Usize) (z : Writes.IORes Unit),
      output.write_all_with d b s = ok (w,z) ↔
      ∃ data, Writes.Trace d.call_mut s b data z ∧ w.val = data.length)
#check (Stdout.exact_stdout :
    ∀ [FileCalls] (b : S U8) (w : Usize) (z : Writes.IORes Unit),
      output.write_all_stdout b = ok (w,z) ↔
      ∃ data, Writes.Trace Stdout.call () b data z ∧ w.val = data.length)
#check (Delivery.Reports.account :
    ∀ [FileCalls] {expected paid : List UInt8} {z : Layout.Reply}, Delivery.Reports expected paid z →
      paid <+: expected ∧ (z = .Ok () ↔ paid = expected))
#check (Delivery.hash_to_stdout :
    ∀ [FileCalls] [rt : B3sumRuntime], Blake3Contract rt → ∀ (m : blake3_servil_core.Mode) (input : S U8)
      (pool : Bool), rt.use_pool_for input.len = ok pool →
      ∀ (a : Args) (len : U64) (fmt : args.OutputFormat) (p : std.path.Path) (v : Layout.Name),
      a.command = .Hash len 0#u64 fmt → len.val ≤ 32 → (Layout.named fmt → Layout.Visible p v) →
      ∀ o : output.OutBuf, o.poisoned = false → o.buf.val.length ≤ 32768 →
      32768 + (Layout.record fmt v ((c2spDigest m input.val).take len.val)).length ≤ UScalar.max .Usize →
      Args.is_standard_32 a = ok true ∧ ∃ h, hash_slice_32 m input = ok h ∧
        Delivery.Settles o (Layout.record fmt v ((c2spDigest m input.val).take len.val)) (Delivery.emit h p a o))
#check (Input.printed :
    ∀ [rt : B3sumRuntime] [FileCalls], Blake3Contract rt →
      ∀ (m : Input.Mode) (f : Input.File) (buf endBuf : Input.Buffer) (eof seq pool : Bool)
        (more : List U8) (after : Input.File),
        file_end.pread_rest_capped f buf 4194304#usize = ok (.Ok (eof,seq),f,endBuf) →
        rt.use_pool_for endBuf.deref.len = ok pool → Input.Suffix m f endBuf eof seq more after →
        endBuf.deref.val.length + more.length < 2^64 →
        ∀ (a : Args) (len : U64) (fmt : args.OutputFormat) (p : std.path.Path) (v : Layout.Name),
        a.command = .Hash len 0#u64 fmt → len.val ≤ 32 → (Layout.named fmt → Layout.Visible p v) →
        ∀ o : output.OutBuf, o.poisoned = false → o.buf.val.length ≤ 32768 →
        32768 + (Layout.record fmt v ((c2spDigest m (endBuf.deref.val ++ more)).take len.val)).length
          ≤ UScalar.max .Usize →
        ∃ ans, file_end.finish_positioned_hash m f buf = ok (.Ok ans,after,endBuf) ∧
          Input.Correct m (endBuf.deref.val ++ more) seq ans ∧
          Delivery.Settles o (Layout.record fmt v ((c2spDigest m (endBuf.deref.val ++ more)).take len.val))
            (Delivery.emit ans.hash p a o))
#check (Packet.exact_reads :
    ∀ [files : FileCalls] {R : Type} {d : Packet.Read R} (live : R → Prop) (r : R) (b : S U8),
      live r → Packet.Honors d live (Packet.floorSize files.minimum.val b.val.length) →
      ∀ (z : Packet.IORes (Usize × Bool)) (t : R) (out : S U8),
        fill d r b = ok (z,t,out) ↔
        ∃ (data tail : List U8) (why : Packet.Stop) (n : Usize),
          Packet.Reads d (Packet.floorSize files.minimum.val b.val.length) r b.val t data tail why ∧
          out.val = data ++ tail ∧ n.val = data.length ∧ z = why.answer n)
#check (Input.partial_never_matches :
    ∀ [B3sumRuntime] [files : FileCalls] (m : Input.Mode) (f : Input.File) (buf endBuf : Input.Buffer)
      (e : Input.Err), files.capped f.fd .Positioned buf 4194304#usize = ok (.Err e,endBuf) →
      endBuf.val ≠ [] → ∀ (display : Str) (expected : Input.Digest) (args : Args) (out last : output.OutBuf),
        Input.report m f buf display expected args out ≠ ok (.Ok true,last))
#check (Input.finish :
    ∀ [rt : B3sumRuntime] [FileCalls], Blake3Contract rt →
      ∀ (m : Input.Mode) (f : Input.File) (buf endBuf : Input.Buffer) (eof seq pool : Bool)
        (more : List U8) (after : Input.File),
        file_end.pread_rest_capped f buf 4194304#usize = ok (.Ok (eof,seq),f,endBuf) →
        rt.use_pool_for endBuf.deref.len = ok pool → Input.Suffix m f endBuf eof seq more after →
        endBuf.deref.val.length + more.length < 2^64 →
        ∃ a, file_end.finish_positioned_hash m f buf = ok (.Ok a,after,endBuf) ∧
          Input.Correct m (endBuf.deref.val ++ more) seq a)
#check (args_reject_duplicate_exact :
    ∀ [rt : B3sumRuntime], HostContract rt → ∀ (flag : Str) (seen : Bool),
      (seen = false → args.reject_duplicate flag seen = ok (.Ok ())) ∧
      (seen = true → ∃ msg : String, args.reject_duplicate flag seen = ok (.Err (.Msg msg))))
#check (outboard_finish_tree_exact :
    ∀ [rt : B3sumRuntime], Blake3Contract rt →
      ∀ (th : CoreTree) (baseLevel : Nat) (len : U64) (whole_groups : Usize)
        (last : CoreLastCv) (cvs : S CoreCv) (out : alloc.vec.Vec U8),
        1 ≤ whole_groups.val → baseLevel + whole_groups.val.log2 ≤ 53 →
        ∀ (hcap : 2 * whole_groups.val ≤ cvs.val.length),
        out.val.length + 64 * whole_groups.val ≤ Usize.max →
        (∀ j (hj : j < whole_groups.val),
          ValidPlace baseLevel j ∧ (cvs.val[j]'(by omega)).place.val = placeNat baseLevel j) →
        last.first_chunk.val = whole_groups.val * 2 ^ baseLevel →
        1024 * whole_groups.val * 2 ^ baseLevel + last.len.val = len.val →
        let leaves : List (List UInt8) :=
          ((cvs.val.take whole_groups.val).map fun c => c.value.val.map byte) ++
            [last.value.val.map byte]
        ∃ (h : blake3_servil_core.Hash) (cvs' : S CoreCv) (out' : alloc.vec.Vec U8),
          outboard.finish_tree th len whole_groups last cvs out = ok (h, cvs', out') ∧
          out'.val.map byte = out.val.map byte ++ baoPreOrder (thKey th) (thFlags th) leaves ∧
          out'.val.length = out.val.length + 64 * whole_groups.val ∧
          h.val.map byte = merkleRoot (thKey th) (thFlags th) leaves)
#check (args_is_option_like_exact :
    ∀ (val : std.ffi.os_str.OsStr),
      args.is_option_like val =
        ok (if h : 1 < val.val.length then decide (val.val[0]'(by omega) = 45#u8) else false))
#check (ordered_collector_finish_incomplete_panics :
    ∀ {T : Type} (c : OrderedCollector T) (ctx : Str),
      c.stopped = false → c.emitted.val ≠ c.results.val.length →
      OrderedCollector.finish c ctx = fail .panic)
#check (win_glob_fold_ascii_u16_exact :
    ∀ (u : U16),
      ∃ r : U16, win_glob.fold_ascii_u16 u = ok r ∧
        r.val = (if 65 ≤ u.val ∧ u.val ≤ 90 then u.val + 32 else u.val))
"""

LINUX_SIGNATURES = """
#check (Cache.eof :
    ∀ {R : Type} [FileCalls] (d : Cache.Read R) (cap : Usize), Cache.Bounded d cap →
      ∀ (i : Usize) (r : R), i.val ≤ cap.val → ∀ n,
        file_end.cached_then_plain d cap i r = ok (.Ok (.Eof n)) →
          i.val ≤ n.val ∧ n.val < cap.val ∧ Cache.Waiting d cap n (i,r,8#i32) ∧
            ∃ s t, d.call_mut s (n,0#i32) = ok (0#isize,t))
"""


def linux(target: str) -> bool:
    return '-linux-' in target


def claims_for(target: str):
    return CLAIMS + (LINUX_CLAIMS if linux(target) else ())


def defs_for(target: str):
    return DEFINITIONS + (LINUX_DEFINITIONS if linux(target) else ())


def default_target() -> str:
    sys_name = platform.system()
    mach = platform.machine().lower()
    if sys_name == 'Darwin' and mach in ('arm64', 'aarch64'):
        return 'aarch64-apple-darwin'
    if sys_name == 'Darwin' and mach in ('x86_64', 'amd64'):
        return 'x86_64-apple-darwin'
    if sys_name == 'Linux' and mach in ('x86_64', 'amd64'):
        return 'x86_64-unknown-linux-gnu'
    if sys_name == 'Linux' and mach in ('arm64', 'aarch64'):
        return 'aarch64-unknown-linux-gnu'
    raise RuntimeError(f'unsupported host platform {sys_name}/{mach}')


class LeanFailure(RuntimeError):
    def __init__(self, module: str, rc: int, output: str):
        self.module, self.rc, self.output = module, rc, output
        super().__init__(f'{module}: Lean exit {rc}\n{output[:1200]}')


def run(cmd, *, cwd=None, env=None, out=None, timeout=None, module=None):
    if timeout is not None:
        cmd = ['timeout', '-k', '2s', f'{timeout}s', *cmd]
    p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if out:
        Path(out).write_text(p.stdout)
    if p.returncode != 0:
        if module is not None:
            raise LeanFailure(module, p.returncode, p.stdout)
        sys.stderr.write(p.stdout)
        raise SystemExit(p.returncode)
    return p.stdout


def pinned(env, aeb, leanbin):
    rustc = run(['rustc', '-vV'], env=env)
    assert f'commit-hash: {RUST}' in rustc, rustc
    charon = run(['charon', 'version'], env=env)
    assert CHARON in charon, charon
    aeneas = run(['aeneas', '-version'], env=env)
    assert AENEAS in aeneas, aeneas
    lean = run([str(leanbin / 'lean'), '--version'], env=env)
    assert LEAN in lean, lean
    for tool in ('leanexport', *certificate.CHECKERS):
        assert (leanbin / tool).is_file(), f'missing pinned Lean tool: {tool}'
    spec = VER / 'spec' / 'Blake3.lean'
    got = sha256(spec.read_bytes()).hexdigest()
    assert got == SPEC_SHA256, f'spec/Blake3.lean sha256 mismatch: {got}'
    assert (aeb / '.lake/build/lib/lean/Aeneas.olean').is_file()


def check_axioms(text, expected):
    seen = {}
    for line in text.splitlines():
        m = re.fullmatch(r"'([^']+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)", line)
        if m:
            assert m[1] not in seen, 'duplicate axiom report: ' + m[1]
            seen[m[1]] = {x.strip() for x in (m[2] or '').split(',') if x.strip()}
    assert tuple(seen) == expected, f'wrong axiom reports: {set(expected) ^ set(seen)}'
    for c in expected:
        bad = seen[c] - certificate.AXIOMS
        assert not bad, f'{c} depends on non-standard axioms: {bad}'
    return {c: sorted(seen[c]) for c in expected}


def norm_funs(text: str) -> list[str]:
    """Compare profiles only; never fed back to Lean. Retain operands and operations."""
    ops = {'add': '+', 'sub': '-', 'mul': '*'}
    def checked(m):
        return f'{m[2]} {ops[m[1]]} {m[3]}'
    text = re.sub(r'lift \(Std\.(?:U8|Usize|U64)\.wrapping_(add|sub|mul) ([\w#.]+|«at») ([\w#.]+)\)',
                  checked, text)
    text = text.replace('then ok (Std.U16.wrapping_add u 32#u16)', 'then u + 32#u16')
    text = text.replace('lift (Std.U8.wrapping_shr b (IScalar.hcast .U32 4#i32))', 'b >>> 4#i32')
    assert 'wrapping_' not in text, 'unaudited wrapping arithmetic'
    # The same then-branch fits on the previous line in dev only.
    return [s.strip() for s in text.replace('then let i ← b - 48#u8', 'then\nlet i ← b - 48#u8').splitlines()]


def check_profile_delta(dev_dir: Path, rel_dir: Path, target: str) -> dict:
    dt = (dev_dir / 'gen' / 'B3sum' / 'Types.lean').read_text()
    rt = (rel_dir / 'gen' / 'B3sum' / 'Types.lean').read_text()
    assert dt == rt, 'dev/release Types.lean diverged'
    df = (dev_dir / 'gen' / 'B3sum' / 'Funs.lean').read_text()
    rf = (rel_dir / 'gen' / 'B3sum' / 'Funs.lean').read_text()
    dev_massert = df.count('massert ')
    rel_massert = rf.count('massert ')
    assert dev_massert == 0 and rel_massert == 0, f'unexpected massert counts dev={dev_massert} rel={rel_massert}'
    rel_wrap = rf.count('wrapping_')
    dev_wrap = df.count('wrapping_')
    expected = 44 if linux(target) else 42
    assert dev_wrap == 0 and rel_wrap == expected, f'unexpected wrapping op counts dev={dev_wrap} rel={rel_wrap}'
    # Check the output, XOF and input sites explicitly, including integer widths.
    for site, count in (
        ('let written1 ← lift (Std.Usize.wrapping_add written n1)', 1),
        ('let i1 ← lift (Std.U8.wrapping_shr b (IScalar.hcast .U32 4#i32))', 1),
        ('let i4 ← lift (Std.Usize.wrapping_mul 2#usize i)', 1),
        ('let i8 ← lift (Std.Usize.wrapping_mul 2#usize i)', 1),
        ('let i9 ← lift (Std.Usize.wrapping_add i8 1#usize)', 1),
        ('let len1 ← lift (Std.U64.wrapping_sub len i2)', 1),
        ('let i2 ← lift (Std.U64.wrapping_add i1 val)', 1),
        ('let i4 ← lift (Std.U64.wrapping_add i3 val)', 1),
        ('let i3 ← lift (Std.Usize.wrapping_sub i2 filled)', 1),
        ('let filled1 ← lift (Std.Usize.wrapping_add filled n)', 3),
        ('let at1 ← lift (Std.Usize.wrapping_add «at» i)', 2 if linux(target) else 0),
    ):
        assert rf.count(site) == count, (site, count)
    # Release recomputes a few temporaries in the hex encoder, the
    # digest writer and outboard.node. Coalesce only these exact sequences.
    rf_cse = rf.replace(
        '    let i8 ← lift (Std.Usize.wrapping_mul 2#usize i)\n'
        '    let i9 ← lift (Std.Usize.wrapping_add i8 1#usize)\n'
        '    let s ← Slice.update dst1 i9 i7\n',
        '    let i8 ← i4 + 1#usize\n'
        '    let s ← Slice.update dst1 i8 i7\n',
    ).replace(
        '  let i2 ← lift (Std.Usize.wrapping_mul 2#usize take)\n'
        '  let s3 ←\n'
        '    core.array.Array.index (core.ops.index.IndexSlice\n'
        '      (core.slice.index.SliceIndexRangeToUsizeSlice Std.U8)) hex_buf1\n'
        '      { «end» := i2 }\n',
        '  let s3 ←\n'
        '    core.array.Array.index (core.ops.index.IndexSlice\n'
        '      (core.slice.index.SliceIndexRangeToUsizeSlice Std.U8)) hex_buf1\n'
        '      { «end» := i1 }\n',
    ).replace(
        '    then\n'
        '      let i3 ← lift (Std.Usize.wrapping_sub layer 1#usize)\n'
        '      let i4 ← lift (Std.Usize.wrapping_mul 2#usize index)\n'
        '      outboard.node cvs layers i3 i4 out\n'
        '    else\n'
        '      let i3 ← lift (Std.Usize.wrapping_mul 2#usize index)\n'
        '      let a ← outboard.value cvs below i3\n'
        '      let s ← lift (Array.to_slice a)\n'
        '      let out1 ← alloc.vec.Vec.extend_from_slice core.clone.CloneU8 out s\n'
        '      let i4 ← lift (Std.Usize.wrapping_mul 2#usize index)\n'
        '      let i5 ← lift (Std.Usize.wrapping_add i4 1#usize)\n'
        '      let a1 ← outboard.value cvs below i5\n'
        '      let s1 ← lift (Array.to_slice a1)\n'
        '      let out2 ← alloc.vec.Vec.extend_from_slice core.clone.CloneU8 out1 s1\n'
        '      let i6 ← lift (Std.Usize.wrapping_sub layer 1#usize)\n'
        '      let i7 ← lift (Std.Usize.wrapping_mul 2#usize index)\n'
        '      let out3 ← outboard.node cvs layers i6 i7 out2\n'
        '      let i8 ← lift (Std.Usize.wrapping_sub layer 1#usize)\n'
        '      let i9 ← lift (Std.Usize.wrapping_mul 2#usize index)\n'
        '      let i10 ← lift (Std.Usize.wrapping_add i9 1#usize)\n'
        '      outboard.node cvs layers i8 i10 out3\n',
        '    then outboard.node cvs layers i i1 out\n'
        '    else\n'
        '      let a ← outboard.value cvs below i1\n'
        '      let s ← lift (Array.to_slice a)\n'
        '      let out1 ← alloc.vec.Vec.extend_from_slice core.clone.CloneU8 out s\n'
        '      let i3 ← i1 + 1#usize\n'
        '      let a1 ← outboard.value cvs below i3\n'
        '      let s1 ← lift (Array.to_slice a1)\n'
        '      let out2 ← alloc.vec.Vec.extend_from_slice core.clone.CloneU8 out1 s1\n'
        '      let out3 ← outboard.node cvs layers i i1 out2\n'
        '      let i4 ← i1 + 1#usize\n'
        '      outboard.node cvs layers i i4 out3\n',
    )
    assert norm_funs(df) == norm_funs(rf_cse), 'dev/release Funs.lean diverged outside audited arithmetic'
    return {
        'types_identical': True,
        'dev_massert': dev_massert,
        'release_massert': rel_massert,
        'dev_wrapping_ops': dev_wrap,
        'release_wrapping_ops': rel_wrap,
        'audited_delta': f'wrapping_add/sub/mul/shr and repeated temporaries ({rel_wrap} sites release, {dev_wrap} dev)',
    }


def input_digest() -> str:
    paths = [ROOT / n for n in ('Cargo.lock', 'Cargo.toml', 'build.rs', 'build_version.rs')]
    paths += list((ROOT / 'src').rglob('*.rs')) + list(VER.rglob('*.lean'))
    paths += [VER / script for script in ('check.py', 'certificate.py', 'run.py', 'output_lower.py',
                                         'controls.py', 'examples.py', 'locked.py', 'core_equality.py',
                                         'manifest.py', 'manifest_lower.py', 'parse_line.py', 'parse_lower.py',
                                         'decode.py', 'decode_lower.py')]
    entries = {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}
    return sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def check_llbc(path: Path, target: str, prof: str, source: Path) -> dict:
    inputs = locked.source_inputs(path, source, target, prof, 'b3sum')
    assert {'src/main.rs', 'src/file_end.rs', 'src/output.rs', 'src/check.rs', 'src/args.rs',
            'src/outboard.rs', 'src/win_glob.rs'} <= inputs.keys()
    return inputs


def bind_funs(raw: str) -> str:
    """Bind services, mutable callback shapes and the mixed-width shift.
    Keep a byte-exact inverse. Do not replace wrapping by checked arithmetic.
    """
    marker = f'namespace {NS}\n'
    extra = 'variable [rt : B3sumRuntime] [files : FileCalls]\n'
    assert raw.count(marker) == 1 and extra not in raw
    text = raw.replace(marker, marker + extra)
    # The generated parameter `output` shadows the module in these calls.
    ident = 'output.for_each_output_block_loop'
    qualified = NS + '.' + ident
    assert qualified not in raw
    for indent in (6, 2):
        lead = '\n' + ' ' * indent
        assert text.count(lead + ident) == 1
        text = text.replace(lead + ident, lead + qualified)
    # In the printer, the parameter `args` shadows its module too.
    pattern = '| args.OutputFormat.'
    scoped = '| ' + NS + '.args.OutputFormat.'
    assert text.count(pattern) == 2 and scoped not in raw
    text = text.replace(pattern, scoped)
    # The formatter passes &mut OutBuf. Use the exact two-part return
    # already present in the generated closure and in each call site.
    callback = 'core.ops.function.FnOnce '
    loan = 'BorrowOnce '
    assert loan not in raw
    for closure in ('T0', 'output.print_hash_output.closure'):
        suffix = closure + ' output.OutBuf'
        assert text.count(callback + suffix) == 1
        text = text.replace(callback + suffix, loan + suffix)
    assert text.count('coreopsfunctionFnOnceT0TupleMut0OutBufResultTupleErrorInst.call_once') == 5
    # U8.wrapping_shr requires a U32 count. Retain the actual Rust I32
    # operand and make the low-bit conversion explicit for release only.
    shift = r'Std\.U8\.wrapping_shr b '
    before = 'Std.U8.wrapping_shr b '
    prefix = before + '(IScalar.hcast .U32 '
    assert prefix not in raw
    text, n = re.subn(shift + r'(\d+#i32)\)', prefix + r'\1))', text)
    assert n == text.count('wrapping_shr') and n <= 1
    restored = re.sub(re.escape(prefix) + r'(\d+#i32)\)\)', before + r'\1)', text)
    restored = restored.replace(loan, callback).replace(scoped, pattern)
    assert restored.replace(qualified, ident).replace(extra, '') == raw
    return text


def check_readers(raw: str) -> None:
    """Require both inferred &mut reader shapes; see FileCalls.counted.
    The generic by-value external template has no reader writeback.
    Check the actual uses rather than patching either call or return.
    """
    calls = re.findall(
        r'let \(r, hasher2, (\w+)\) ←\s+update_from_counted \(Mut0R.Insts.AllocIoReadRead\s+'
        r'([\w.]+)\) hasher1 (\w+)\b', raw)
    assert raw.count('update_from_counted') == 2 and calls == [
        ('file1', 'std.fs.File.Insts.AllocIoReadRead', 'file'),
        ('_', 'file_end.PreadReader.Insts.AllocIoReadRead', 'reader'),
    ], f'review reader writebacks: {calls}'
    assert raw.count('read := Mut0R.Insts.AllocIoReadRead.read readReadInst') == 1


def output_shapes(raw: str) -> None:
    """Check the shape of each loan, not the byte counts, fd, literal
    values or argument order to be proved by Lean. No pointer may be
    used as an integer or escape the modeled write call.
    """
    text = ' '.join(re.sub(r'/-.*?-/', '', raw, flags=re.S).split())
    assert not re.search(r'\b(?:sorry|axiom|admit|unsafe|opaque|native_decide)\b', text)
    count = 'coreopsfunctionFnOnceT0TupleMut0OutBufResultTupleErrorInst.call_once'
    replies = re.findall(r'let \(r\d*, out\d+\) ← ' + re.escape(count) + r' write_digest out\d*\b', text)
    assert len(replies) == text.count(count) == 5, 'review digest writebacks'
    assert text.count('(tupled_args : output.OutBuf) : Result ((core.result.Result Unit err.Error) × output.OutBuf)') == 1
    assert text.count('alloc.io.error.Error.new ') == 2 and text.count('std.path.Path.to_string_lossy ') == 1
    for symbol in ('core.slice.Slice.as_ptr', 'core.ptr.const_ptr.RawPtrConstT.cast', 'libc.unix.write'):
        assert text.count(symbol) == 1, symbol
    fn = text.split('output.write_all_stdout.closure.Insts.CoreOpsFunctionFnMutTupleShared1SliceU8ResultUsizeError.call_mut ', 1)[1]
    fn = fn.split('def ', 1)[0]
    assert 'let p ← core.slice.Slice.as_ptr tupled_args let p1 ← core.ptr.const_ptr.RawPtrConstT.cast core.ffi.c_void p ' in fn
    assert re.search(r'let rc ← libc\.unix\.write \S+ p1 \S+ ', fn)
    assert len(re.findall(r'\bp1?\b', fn)) == 4, 'review pointer uses'


def external_templates(folder: Path, target: str) -> dict:
    """Review additions and changes to any external signature. The
    templates contain axioms: they are checked here but never imported.
    Ignore comments (incl. line numbers and toolchain install paths).
    """
    expected = {
        'TypesExternal_Template.lean': 'd3e2c6cf557645205a4d560cf03309364abb1aee1e925a37a2f4e00c3dec17b2',
        'FunsExternal_Template.lean': ('f120dcee51ffeb16e281aa077f42ffb09c6c662ed18c93b6516c1b3658502ce6'
                                       if linux(target) else
                                       '6247199140086159e33749f32bc224eaa0307f4771e009cdb9d6297e016a3b44'),
    }
    return locked.templates(folder, expected)


def output_sources(folder: Path) -> None:
    meta = json.loads((folder / 'translation.json').read_bytes())
    assert (meta['charon_version'], meta['aeneas_version'], meta['crate']) == (CHARON, AENEAS, 'b3sum')
    funcs = [f for f in meta['functions'] if f['is_local'] and f['source']['file'] == 'src/output.rs']
    assert [f['lean_name'] for f in funcs if f['is_opaque']] == ['output.escape_terminal_text']
    translated = [f['lean_name'] for f in funcs if f['lean_file'] == 'Funs.lean' and not f['is_opaque']]
    for root in OUTPUT_ROOTS:
        symbol = root.replace('crate::', NS + '.').replace('::', '.')
        assert translated.count(symbol) == 1, symbol


def plan(target: str, stop_after: str | None = None) -> tuple[tuple[str, ...], set[str]]:
    """Discover the required extractions and all prerequisite proofs from
    imports. No fallback to oleans from a successful run, even for controls.
    """
    order = MODULES + (LINUX_MODULES if linux(target) else ())
    assert stop_after is None or stop_after in order, (target, stop_after)
    needed = {stop_after or order[-1]}
    generated = {group[-1] for group in GENERATED}
    for i in reversed(range(len(order))):
        name = order[i]
        if name not in needed:
            continue
        src = locked.lean_root(VER, name, target) / f'{name}.lean'
        for dep in re.findall(r'^(?:public )?import ([\w.]+)', src.read_text(), re.M):
            path = dep.replace('.', '/')
            assert path in order[:i] or path in generated or path in {'Aeneas', 'Blake3', 'Checked'}, (name, dep)
            needed.add(path)
    if stop_after is None:
        assert set(order) | generated <= needed, 'unreachable proofs or Rust translation'
    return tuple(m for m in order if m in needed), generated & needed


def proof_order(target: str, stop_after: str | None = None) -> tuple[str, ...]:
    return plan(target, stop_after)[0]


def binary(prof: str, target: str, src_root: Path, env: dict, w: Path, *, roots, stem, namespace, adapt, cuts=()):
    """Same source and translation flags, independent slice and artifact directories."""
    for folder in ('raw', 'adapted'):
        (w / folder).mkdir(parents=True)
    llbc = w / (stem + '.llbc')
    charon_cmd = [
        'charon', 'cargo', '--sysroot', 'default', '--preset=aeneas',
        '--no-dedup-serialized-ast', '--dest-file', str(llbc),
    ]
    if target != default_target() or stem != 'b3sum':
        # Still run all rustc passes. Cross-checking the binary crate's
        # *source* on another host does not require a foreign linker.
        charon_cmd += ['--rustc-arg=-Zno-link']
    for s in roots:
        charon_cmd += ['--start-from', s]
    for o in (*cuts, *OPAQUE):
        charon_cmd += ['--opaque', o]
    if stem == 'b3sum' and linux(target):
        charon_cmd += ['--include', 'libc::unix::linux_like::linux::RWF_NOWAIT']
    charon_cmd += ['--', '--bin', 'b3sum', '--locked', '--target', target]
    if prof == 'release':
        charon_cmd.append('--release')
    run(charon_cmd, cwd=src_root, env=env, out=w / 'charon.log', timeout=180)
    if stem == 'b3sum':
        inputs = check_llbc(llbc, target, prof, src_root)
    else:
        assert stem in ('manifest', 'parse', 'decode')
        inputs = locked.source_inputs(llbc, src_root, target, prof, 'b3sum')
    # Aeneas derives its Lean module prefix from the LLBC basename.
    adapted = w / 'adapted' / llbc.name
    edits = adapt(llbc, adapted)
    translate(src_root, env, w, namespace, adapted)
    return inputs, edits


def translate(src_root: Path, env: dict, w: Path, namespace: str, adapted: Path):
    translated = run([
        'aeneas', '-backend', 'lean', '-namespace', namespace, '-split-files',
        '-no-progress-bar', '-emit-json', '-max-heartbeats', '8000000',
        '-max-recdepth', '16000', '-print-error-emitters', '-filter-trait-methods',
        '-dest', str(w / 'raw'), str(adapted),
    ], cwd=src_root, env=env, out=w / 'aeneas.log', timeout=120)
    assert 'partial file' not in translated and '[Error' not in re.sub(r'\033\[[0-9;]*m', '', translated)


def parser(prof: str, target: str, w: Path, src_root: Path, env: dict):
    gen = w / 'gen/Parse'
    gen.mkdir(parents=True)
    proof = gen / 'FlowCheck.lean'
    src = w / 'Parse'
    with tempfile.TemporaryDirectory(dir=w) as scratch:
        c_env = dict(env, CARGO_TARGET_DIR=scratch, CARGO_INCREMENTAL='0')
        inputs, first = binary(prof, target, src_root, c_env, src, roots=parse_line.ROOTS, cuts=parse_line.CUTS,
            stem='parse', namespace='parse_api', adapt=lambda a, b: parse_line.lower.adapt(a, b, proof))
        alternate = src / 'alternate'
        for sub in ('raw', 'adapted'):
            (alternate / sub).mkdir(parents=True)
        path = alternate / 'adapted/parse.llbc'
        second = parse_line.lower.adapt(src / 'parse.llbc', path, proof, parse_line.lower.CODES[1])
        translate(src_root, c_env, alternate, 'parse_api', path)
    return parse_line.stage(w, inputs, [first, second], write=True)


def checked_slice(part, prof: str, target: str, w: Path, src_root: Path, env: dict):
    """Single-capture reader or decoder with a separate flow certificate."""
    assert part in (manifest, decode)
    folder = part.API[-1].split('/')[0]
    stem = folder.lower()
    plan = w / 'gen' / (part.FLOW[-1] + '.lean')
    plan.parent.mkdir(parents=True)

    def adapt(source, path):
        return part.lower.adapt(source, path, plan)

    with tempfile.TemporaryDirectory(dir=w) as scratch:
        c_env = dict(env, CARGO_TARGET_DIR=scratch, CARGO_INCREMENTAL='0')
        inputs, flow = binary(prof, target, src_root, c_env, w / folder, roots=part.ROOTS,
                              stem=stem, namespace=stem + '_api', adapt=adapt)
    if part is decode:
        return decode.stage(w, inputs, flow, prof, write=True)
    return manifest.stage(w, inputs, flow, write=True)


def application(prof: str, target: str, out_dir: Path, src_root: Path, env: dict):
    w = out_dir / prof
    (w / 'gen/B3sum').mkdir(parents=True)
    c_env = dict(env, CARGO_TARGET_DIR=str(out_dir / 'cargo-target'))
    roots = START_FROM + (LINUX_ROOTS if linux(target) else ()) + OUTPUT_ROOTS
    inputs, edits = binary(prof, target, src_root, c_env, w, roots=roots,
                           stem='b3sum', namespace=NS, adapt=output_lower.adapt)
    output_sources(w / 'raw')
    templates = external_templates(w / 'raw', target)
    shutil.copy2(VER / 'B3sum' / 'TypesExternal.lean', w / 'gen' / 'B3sum' / 'TypesExternal.lean')
    shutil.copy2(VER / 'B3sum' / 'FunsExternal.lean', w / 'gen' / 'B3sum' / 'FunsExternal.lean')

    shutil.copy2(w / 'raw/Types.lean', w / 'gen/B3sum/Types.lean')
    raw = (w / 'raw/Funs.lean').read_text()
    check_readers(raw)
    output_shapes(raw)
    (w / 'gen/B3sum/Funs.lean').write_text(bind_funs(raw))
    return inputs, edits, templates


def verify_profile(prof: str, target: str, out_dir: Path, src_root: Path, env: dict, aeb: Path, leanbin: Path,
                   *, stop_after: str | None = None, core_fault=None):
    w = out_dir / prof
    w.mkdir(parents=True)
    (w / 'obj').mkdir()
    modules, slices = plan(target, stop_after)
    assert core_fault is None or (stop_after and 'Api/Funs' in slices)
    if 'B3sum/Funs' in slices:
        inputs, edits, templates = application(prof, target, out_dir, src_root, env)
    if 'Api/Funs' in slices:
        core = locked.extract(run, w, src_root, prof, target, env, pool=False, fault=core_fault)
    if 'Pool/Funs' in slices:
        pool = locked.extract(run, w, src_root, prof, target, env, pool=True)
    if 'Manifest/Funs' in slices:
        assert 'Manifest/FlowCheck' in slices
        lines = checked_slice(manifest, prof, target, w, src_root, env)
        if 'B3sum/Funs' in slices:
            assert lines['inputs'].items() <= inputs.items()
    if 'Parse/Funs' in slices:
        assert {'Parse/FlowCheck', 'Api/Funs'} <= slices
        parsed = parser(prof, target, w, src_root, env)
        constructor = parse_line.match_library(w, core['package']['index'])
        if 'B3sum/Funs' in slices:
            assert parsed['inputs'].items() <= inputs.items()
    if 'Decode/Funs' in slices:
        assert {'Decode/Plan', 'Parse/Funs'} <= slices
        decoded = checked_slice(decode, prof, target, w, src_root, env)
        assert decoded['inputs'].items() <= parsed['inputs'].items()
    if {'B3sum/Funs', 'Api/Funs', 'Pool/Funs'} <= slices:
        callers = locked.match_callers(w / 'raw', w / 'Api', w / 'Pool', core['package']['index'])
        assert pool['inputs']['src/main.rs'] == inputs['src/main.rs']

    libs = [str(w / 'obj'), str(aeb / '.lake/build/lib/lean')]
    for pkg in sorted((aeb / '.lake/packages').iterdir()):
        lib = pkg / '.lake/build/lib/lean'
        if lib.is_dir():
            libs.append(str(lib))
    l_env = dict(env, LEAN_PATH=':'.join(libs))

    def compile_lean(src: Path, obj: Path, log: Path, *, root: Path):
        return run([
            str(leanbin / 'lean'), '-s', '192000', '-R', str(root),
            '-Dweak.linter.concreteInstances=false', '-DwarningAsError=true',
            '-o', str(obj), str(src),
        ], env=l_env, out=log, timeout=120, module=src.relative_to(root).with_suffix('').as_posix())

    compile_lean(VER / 'spec' / 'Blake3.lean', w / 'obj' / 'Blake3.olean', w / 'Blake3.log', root=VER / 'spec')
    compile_lean(VER / 'Checked.lean', w / 'obj' / 'Checked.olean', w / 'Checked.log', root=VER)
    # Two or more slices can use the same static module. Compile each once
    # in dependency order even for an isolated parser or core control.
    for m in dict.fromkeys(m for group in GENERATED if group[-1] in slices for m in group):
        root = w / 'gen' if (w / 'gen' / f'{m}.lean').is_file() else locked.lean_root(VER, m, target)
        obj = w / 'obj' / f'{m}.olean'
        obj.parent.mkdir(parents=True, exist_ok=True)
        compile_lean(root / f'{m}.lean', obj, w / (m.replace('/', '.') + '.log'), root=root)

    axioms = {}
    for m in modules:
        root = locked.lean_root(VER, m, target)
        obj = w / 'obj' / f'{m}.olean'
        obj.parent.mkdir(parents=True, exist_ok=True)
        out = compile_lean(root / f'{m}.lean', obj, w / (m.replace('/', '.') + '.log'), root=root)
        if m in ('Claims', 'LinuxClaims'):
            axioms.update(check_axioms(out, CLAIMS if m == 'Claims' else LINUX_CLAIMS))
        if stop_after == m:
            return {'profile': prof, 'stopped_after': m}

    claims = claims_for(target)
    assert stop_after is None and tuple(axioms) == claims
    sig_src = w / 'Signatures.lean'
    sig_src.write_text('import LinuxClaims\n' + SIGNATURES + LINUX_SIGNATURES if linux(target) else SIGNATURES)
    compile_lean(sig_src, w / 'obj' / 'Signatures.olean', w / 'Signatures.log', root=w)

    rec = {
        'profile': prof,
        'target': target,
        'inputs': inputs,
        'output_lower': edits,
        'external_templates': templates,
        'core': core, 'pool': pool, 'joined': callers, 'manifest': lines, 'parser': parsed,
        'constructor': constructor, 'decoder': decoded,
        'claims': len(claims),
        'axioms': axioms,
        'funs_sha256': sha256((w / 'gen' / 'B3sum' / 'Funs.lean').read_bytes()).hexdigest(),
        'types_sha256': sha256((w / 'gen' / 'B3sum' / 'Types.lean').read_bytes()).hexdigest(),
    }

    if stop_after is None:
        ndjson = w / 'proof.ndjson'
        with ndjson.open('wb') as fh:
            p = subprocess.run(
                ['timeout', '-k', '2s', '180s', str(leanbin / 'leanexport'), modules[-1], '--', *claims],
                env=l_env, stdout=fh, stderr=subprocess.PIPE, text=False,
            )
        if p.returncode != 0:
            sys.stderr.write(p.stderr.decode(errors='replace'))
            raise SystemExit(p.returncode)
        digest = sha256(ndjson.read_bytes()).hexdigest()
        replay_info = certificate.replay(ndjson, digest, claims, defs_for(target))
        rec['certificate'] = replay_info
        rec.update(examples.verify(run, default_target(), target, prof, src_root, w, leanbin, l_env))
        print(f'[b3sum-verify] {prof}: {rec["examples"]["rows"]} output and '
              f'{rec["examples"]["check_rows"]} digest comparisons, {rec["examples"]["record_rows"]} framing cases '
              f'{rec["examples"]["parse_rows"]} parser cases and {rec["examples"]["escape_runs"]} escape transcripts '
              f'on host {rec["examples"]["host"]}', flush=True)
    return rec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out_dir', type=Path, nargs='?')
    parser.add_argument('--target', default=default_target())
    args = parser.parse_args()
    target = args.target
    out_dir = fresh_dir(args.out_dir, 'b3sum-check-')
    print(f'[b3sum-verify] artifacts: {out_dir}', flush=True)
    aeb = Path(os.environ['AEB']).resolve()
    leanbin = Path(os.environ['LEANBIN']).resolve()
    env = dict(os.environ)
    pinned(env, aeb, leanbin)
    inputs = input_digest()
    results = {}
    for prof in ('dev', 'release'):
        print(f'[b3sum-verify] verifying {prof} ({target})...', flush=True)
        results[prof] = verify_profile(prof, target, out_dir, ROOT, env, aeb, leanbin)
    assert results['dev']['inputs'] == results['release']['inputs']
    assert results['dev']['examples'] == results['release']['examples']
    for part in ('core', 'pool', 'manifest', 'parser', 'decoder'):
        assert results['dev'][part]['inputs'] == results['release'][part]['inputs']
    assert results['dev']['core']['package'] == results['release']['core']['package']
    assert results['dev']['joined'] == results['release']['joined']
    assert results['dev']['constructor'] == results['release']['constructor']
    for key in ('hex', 'delimiter', 'error_sites'):
        assert results['dev']['output_lower'][key] == results['release']['output_lower'][key], key
    delta = check_profile_delta(out_dir / 'dev', out_dir / 'release', target)
    assert inputs == input_digest(), 'verification inputs changed during run'
    summary = {
        'target': target,
        'input_sha256': inputs,
        'spec_sha256': SPEC_SHA256,
        'claims': len(claims_for(target)),
        'definitions': len(defs_for(target)),
        'profile_delta': delta,
        'core_delta': locked.profile_delta(out_dir / 'dev/gen', out_dir / 'release/gen', target),
        'manifest_delta': manifest.profile_delta(out_dir / 'dev/gen/Manifest', out_dir / 'release/gen/Manifest'),
        'parser_delta': parse_line.profile_delta(out_dir / 'dev/gen/Parse', out_dir / 'release/gen/Parse'),
        'decoder_delta': decode.profile_delta(out_dir / 'dev/gen/Decode', out_dir / 'release/gen/Decode'),
        'profiles': results,
    }
    (out_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(f'[b3sum-verify] PASS: {summary["claims"]} claims, {summary["definitions"]} defs, '
          f'both kernel replays on dev+release ({target})')


if __name__ == '__main__':
    main()
