"""Replay terms only, using this local script, Lean and an independently chosen digest.

    python3 -I -B certificate.py proof.ndjson TRUSTED_POLICY.json dev|release

Does NOT run Cargo, Lean elaboration or scripts from the proof's directory.
This checks a particular proof, not its source correspondence or a binary.
"""
from array import array
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

LEAN = '611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9'
AXIOMS = {'Classical.choice', 'Quot.sound', 'propext'}
CHECKERS = ('leanchecker', 'leanchecker-paranoid')

# Syntactic paths through the actual exported terms. Neither a similarly
# named theorem nor an unrelated definition in the same export suffices.
HEX = ('b3sum_api.output.encode_hex_stack', 'b3sum_api.output.encode_hex_stack_loop.body',
       'b3sum_api.output.encode_hex_stack.HEX', 'B3sumVerify.encodeHex')
WRITER = ('b3sum_api.output.write_all_with', 'b3sum_api.output.write_all_with_loop.body',
          'B3sumVerify.Writes.Trace', 'B3sumVerify.Writes.request')
STDOUT = ('b3sum_api.output.write_all_stdout', 'b3sum_api.libc.unix.write', 'FileCalls.write',
          'B3sumVerify.Stdout.descriptor', 'B3sumVerify.Writes.exact_writes') + WRITER
PRINT = ('b3sum_api.output.print_hash_output', 'b3sum_api.output.write_formatted_line',
         'b3sum_api.output.filepath_to_string', 'b3sum_api.output.write_hash_text',
         'B3sumVerify.Layout.record', 'B3sumVerify.Layout.formatted', 'B3sumVerify.Layout.captured',
         'B3sumVerify.Hex.encoded') + HEX
C2SP = ('B3sumVerify.c2spDigest', 'Blake3.hash', 'Blake3.keyed_hash', 'Blake3.derive_key',
        'Blake3.blake3', 'Blake3.BLAKE3_COMPRESS')
DELIVERY = PRINT + STDOUT + C2SP + ('B3sumVerify.Delivery.collect', 'B3sumVerify.Delivery.Reports',
    'B3sumVerify.Delivery.close_put', 'B3sumVerify.Stdout.exact_stdout',
    'b3sum_api.output.OutBuf.write_bytes', 'b3sum_api.output.OutBuf.flush',
    'b3sum_api.output.OutBuf.check_poison', 'b3sum_api.output.OutBuf.finish_line')
SERIAL = ('B3sumVerify.Locked.run', 'b3sum_api.hash_slice_32', 'B3sumVerify.Locked.link',
          'pool_api.use_pool_for', 'B3sumVerify.Locked.variant', 'B3sumVerify.Locked.serial',
          'actual_api.convenience.hash_with', 'actual_api.Mode.key', 'actual_api.domain.Domain.from_mode',
          'actual_api.throughput.context_key', 'actual_api.platform.words_from_le_bytes_32_loop.body',
          'actual_api.hash_serial', 'actual_api.hash_serial_cold', 'actual_api.hash_serial_from',
          'actual_api.hash_serial_on', 'actual_api.tree.hash', 'actual_api.tree.wide',
          'actual_api.tree.children_loop.body', 'actual_api.tree.root_children',
          'actual_api.tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.parent_root',
          'actual_api.hasher.le_bytes_loop.body',
          'actual_api.platform.Platform.detect', 'actual_api.platform.Sme2Turn.take')
STARTUP = ('Launch.afterInit', 'Launch.cold', 'Launch.warm', 'actual_api.initialize',
           'actual_api.self_test.ensure', 'actual_api.platform.is_initialized', 'actual_api.low_byte_u16',
           'actual_api.self_test.ensure_slow', 'actual_api.self_test.ensure_slow_loop.body',
           'actual_api.self_test.run', 'actual_api.platform.Platform.record',
           'actual_api.platform.Platform.record_loop.body', 'actual_api.platform.with_platform',
           'actual_api.platform.Platform.detect', 'actual_api.platform.Sme2Turn.take')
SHORT_SERIAL = STARTUP + (
    'B3sumVerify.Locked.run', 'b3sum_api.hash_slice_32', 'B3sumVerify.Locked.link',
    'pool_api.use_pool_for', 'B3sumVerify.Locked.variant', 'B3sumVerify.Locked.serial',
    'actual_api.convenience.hash_with', 'actual_api.Mode.key', 'actual_api.domain.Domain.from_mode',
    'actual_api.throughput.context_key', 'actual_api.platform.words_from_le_bytes_32_loop.body',
    'actual_api.hash_serial', 'actual_api.hash_serial_cold', 'actual_api.hash_serial_from',
    'actual_api.hash_serial_on', 'actual_api.tree.hash',
    'actual_api.tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.chunk_root')
SHORT_STEPS = ('Launch.first', 'Launch.published', 'Launch.record_step', 'Launch.replace', 'Launch.slow',
    'Serial.local_turn', 'Serial.short_route', 'Serial.short_on', 'Serial.short_hash_with',
    'Serial.short_context', 'OneBlock.KeyLoad.load', 'Schedule.below', 'B3sumVerify.Locked.short_run_ready')
SHORT_PROOF = SHORT_SERIAL + C2SP + SHORT_STEPS
CHECKED = ('b3sum_api.check.emit_checked_result', 'B3sumRuntime.b3_hash_eq',
           'actual_api.Hash.Insts.CoreCmpPartialEqHash.eq', 'actual_api.ct.eq_32', 'CoreDigest.eq32', 'CoreDigest.load')
SERIAL_PROOF = SERIAL + C2SP + ('B3sumVerify.Locked.digest', 'Serial.hash_with', 'Serial.context',
    'Serial.on_platform', 'OneBlock.KeyLoad.load', 'OneBlock.Encode.output', 'Serial.parent', 'Walk.hash')
LINE = 'manifest_api.check.read_check_line_bounded'
CAP = 'manifest_api.check.MAX_CHECK_LINE_BYTES'
LINE_CALLS = (LINE + '_loop', LINE + '_loop.body',
    LINE + '.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool.call_mut',
    LINE + '.closure_1.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize.call_once',
    'manifest_api.alloc.io.buf_read.BufRead.fill_buf', 'manifest_api.alloc.io.buf_read.BufRead.consume',
    'manifest_api.core.io.error.Error.kind', 'manifest_api.Services.kind',
    'manifest_api.core.io.error.ErrorKind.Insts.CoreCmpPartialEqErrorKind.eq',
    'manifest_api.core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.position',
    'manifest_api.locate', 'manifest_api.core.option.Option.map_or', 'manifest_api.alloc.vec.Vec.clear',
    'Aeneas.Std.alloc.vec.Vec.extend_from_slice', 'Aeneas.Std.core.slice.index.Slice.index',
    'manifest_api.core.str.converts.from_utf8', 'manifest_api.encoded', 'ByteArray.validateUTF8',
    'manifest_api.core.fmt.Arguments.from_str', 'manifest_api.alloc.fmt.format')
LINE_PROOF = (LINE, *LINE_CALLS, 'B3sumVerify.Line.History', 'B3sumVerify.Line.Cut',
    'B3sumVerify.Line.scanned', 'B3sumVerify.Line.request', 'B3sumVerify.Line.history',
    'B3sumVerify.Line.replay', 'B3sumVerify.Line.keep', 'B3sumVerify.Line.bounded',
    'B3sumVerify.Line.decoded', 'B3sumVerify.Line.of_history')
PARSE = 'parse_api.check.parse_check_line'
PARSE_BODIES = ('parse_api.check.hex_half_byte', 'parse_api.check.check_for_invalid_characters',
    'parse_api.output.is_terminal_hazard',
    'parse_api.Tuple.Insts.CoreOpsFunctionFnOnceTupleCharBool.call_once',
    'parse_api.Tuple.Insts.CoreOpsFunctionFnMutTupleCharBool.call_mut',
    PARSE + '.closure_2.Insts.CoreOpsFunctionFnOnceTupleOptionPairShared1StrShared2Str.call_once',
    PARSE + '.closure_1.Insts.CoreOpsFunctionFnOnceTuplePairShared1StrShared2StrPairShared3StrShared4Str.call_once',
    PARSE + '.closure.Insts.CoreOpsFunctionFnOnceTupleShared1StrOptionPairShared2StrShared3Str.call_once',
    PARSE + '_loop.body', PARSE + '_loop', PARSE)
PARSE_CALLS = (*PARSE_BODIES[:-1], 'parse_api.core.str.Str.strip_prefix', 'parse_api.core.str.Str.strip_suffix',
    'parse_api.core.str.Str.rsplit_once', 'parse_api.core.str.Str.split_once', 'parse_api.splitFirst',
    'parse_api.core.str.Str.contains', 'parse_api.core.str.Str.as_bytes', 'parse_api.core.str.Str.chars',
    'parse_api.core.option.Option.and_then', 'Aeneas.Std.core.option.Option.map', 'parse_api.core.option.Option.or_else',
    'parse_api.core.iter.traits.iterator.Iterator.any.default', 'parse_api.visit', 'parse_api.check.unescape',
    'parse_api.Decoder.decode', 'parse_api.blake3_servil_core.OUT_LEN',
    'parse_api.blake3_servil_core.Hash.Insts.CoreConvertFromArrayU832.from',
    'parse_api.std.path.PathBuf.Insts.CoreConvertFromString.from',
    'parse_api.alloc.string.String.Insts.CoreOpsArithAddShared0StrString.add',
    'parse_api.alloc.string.ToString.Blanket.to_string', 'parse_api.alloc.string.String.is_empty',
    'Aeneas.Std.Array.to_slice_mut', 'Aeneas.Std.Array.from_slice', 'Aeneas.Std.Slice.setAtNat',
    'Aeneas.Std.core.slice.Slice.iter_mut', 'Aeneas.Std.core.slice.Slice.chunks_exact',
    'Aeneas.Std.core.slice.iter.IteratorIterMut.next', 'Aeneas.Std.core.slice.iter.IteratorChunksExact.next',
    'actual_api.core.iter.traits.iterator.Iterator.zip.trait_default',
    'actual_api.core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next')
CONSTRUCT = ('actual_api.Hash.Insts.CoreConvertFromArrayU832.from', 'actual_api.Hash.from_bytes', 'actual_api.OUT_LEN')
PARSE_PROOF = (PARSE, *CONSTRUCT, 'B3sumVerify.Parse.constructed', 'B3sumVerify.Parse.output_length',
    'B3sumVerify.Parse.Form', 'B3sumVerify.Parse.selected', 'B3sumVerify.Parse.fields',
    'B3sumVerify.Parse.paired', 'B3sumVerify.Parse.walk', 'B3sumVerify.Parse.one', 'B3sumVerify.Parse.write',
    'B3sumVerify.Parse.nibble', 'B3sumVerify.Parse.finish', 'B3sumVerify.Parse.hazard', 'B3sumVerify.Parse.names',
    'B3sumVerify.Parse.characters', 'B3sumVerify.Parse.recovered', 'B3sumVerify.Parse.segments',
    'B3sumVerify.Parse.delimited', 'B3sumVerify.encodeHex')
PARSE_JOIN = PARSE_PROOF + ('B3sumVerify.Parse.grammar',)
PASSED = 'B3sumVerify.Parse.Passed'
SHORT_PASSED = 'B3sumVerify.Parse.ShortPassed'
ENTRY = ('B3sumVerify.Line.standard', CAP, LINE, 'B3sumVerify.Parse.readAs', PARSE,
         'B3sumVerify.Parse.application', 'b3sum_api.check.ParsedCheckLine.display_str',
         'B3sumVerify.Locked.checkRun', 'B3sumRuntime.escape_terminal_text', *SERIAL, *CHECKED)
SHORT_ENTRY = ('B3sumVerify.Line.standard', CAP, LINE, 'B3sumVerify.Parse.readAs', PARSE,
               'B3sumVerify.Parse.application', 'b3sum_api.check.ParsedCheckLine.display_str',
               'B3sumVerify.Locked.shortCheckRun', 'B3sumRuntime.escape_terminal_text',
               *SHORT_SERIAL, *CHECKED)
SHORT_ROOTS = frozenset((
    'B3sumVerify.Locked.short_digest', 'B3sumVerify.Locked.short_verdict',
    'B3sumVerify.Locked.short_quiet', 'B3sumVerify.Locked.short_stdout',
    'B3sumVerify.Locked.short_file_verdict', 'B3sumVerify.Parse.short_quiet',
    'B3sumVerify.Escape.short_quiet', 'B3sumVerify.Escape.short_transfer',
))

DECODE = 'decode_api.check.unescape'
DECODE_BODIES = ('decode_api.check.hex_half_byte',
    *(DECODE + '.closure' + (f'_{i}' if i else '') + '.Insts.CoreOpsFunctionFnOnceTupleError' +
      ('Error' if i in (0, 1, 4) else '') + '.call_once' for i in reversed(range(6))),
    *(DECODE + suffix for suffix in ('_loop0_loop0.body', '_loop0_loop0', '_loop0.body', '_loop0', '')))
DECODE_CALLS = (*DECODE_BODIES[:-1], *('decode_api.' + s for s in (
    'count', 'decode', 'core.str.Str.len', 'core.str.Str.find', 'core.str.Str.strip_prefix',
    'core.str.Str.as_bytes', 'core.str.Str.chars', 'core.str.iter.Chars.Insts.CoreIterTraitsIteratorIteratorChar.next',
    'Str.Insts.CoreOpsIndexIndex.index', 'core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexStrStr.index',
    'core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexStrStr.index', 'core.option.Option.ok_or_else',
    'core.char.methods.Char.from_u32', 'Char.Insts.CoreConvertFromU8.from', 'core.ops.range.RangeInclusive.contains',
    'alloc.string.String.with_capacity', 'alloc.string.String.push', 'alloc.string.String.push_str',
    'alloc.string.String.shrink_to_fit')),
    'Aeneas.Std.Slice.index_usize', 'Aeneas.Std.core.slice.iter.IteratorSliceIter.next',
    'Aeneas.Std.core.result.Result.map_err', 'Aeneas.Std.SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter',
    'String.fromUTF8?', 'Nat.isValidChar', 'parse_api.splitFirst', 'parse_api.core.str.Str.as_bytes',
    'parse_api.core.str.Str.chars')
DECODE_CODE = (DECODE, *DECODE_CALLS)
ESCAPE = 'B3sumVerify.Escape.'
LINKED = ESCAPE + 'linked'
COMPARED = ESCAPE + 'Compared'
SHORT_COMPARED = ESCAPE + 'ShortCompared'


def escape(symbols):
    return tuple(ESCAPE + s for s in symbols.split())


RESOLVE = (*escape('Record Name spelled resolved success linked'), DECODE, 'parse_api.Decoder.decode',
           'B3sumVerify.Parse.grammar', PARSE)
PATHS = {
    'DecodeFlow.lookup': ('DecodeFlow.Tree.table', 'DecodeFlow.Tree.resolve', 'List.lookup'),
    'DecodeFlow.checked': ('DecodeFlow.original', 'DecodeFlow.adapted', 'DecodeFlow.Preserved',
        'DecodeFlow.Program.round', 'DecodeFlow.Code.expand', 'DecodeFlow.Tree.table', 'DecodeFlow.Tree.ends',
        'DecodeFlow.Tree.paths'),
    ESCAPE + 'success': escape('total accepts start progress final lead branch short trailing unknown token hex '
        'unicode value digit advance accumulate shift shifted after before front first invalid Token Reads number')
        + DECODE_CODE,
    ESCAPE + 'failure': escape('success total invalid') + DECODE_CODE,
    ESCAPE + 'entry': RESOLVE + tuple(s for s in PARSE_CALLS if s not in RESOLVE),
    ESCAPE + 'framed': RESOLVE + LINE_PROOF + ('B3sumVerify.Parse.framed', CAP),
    ESCAPE + 'label': (*escape('Name spelled bounded success linked'), DECODE, 'parse_api.Decoder.decode', PARSE,
        'B3sumVerify.Parse.grammar', 'B3sumVerify.Parse.names', 'b3sum_api.check.ParsedCheckLine.display_str',
        'B3sumVerify.Parse.display'),
    ESCAPE + 'quiet': RESOLVE + (COMPARED, 'B3sumVerify.Parse.quiet', PASSED, *(a for a in ENTRY if a != PARSE), *C2SP),
    ESCAPE + 'short_quiet': RESOLVE + (SHORT_COMPARED, 'B3sumVerify.Parse.short_quiet', SHORT_PASSED,
        *(a for a in SHORT_ENTRY if a != PARSE), *C2SP, *SHORT_STEPS),
    ESCAPE + 'parseOutput': (*escape('recordName clean character inverse Token Reads success linked'),
        'B3sumVerify.Parse.grammar', PARSE, DECODE),
    ESCAPE + 'distinct': escape('recovers inverse success marker text plainOutput shownText') + (DECODE,),
    ESCAPE + 'issue': (*escape('cost outputLine packet marker text render spelling quote'),
        'B3sumVerify.Locked.stdout', 'B3sumVerify.Locked.digest', 'B3sumVerify.Parse.wire', *SERIAL, *DELIVERY),
    ESCAPE + 'recheck': (*escape('boundary countBytes original marker recordName packet quiet Compared resolved success'),
        DECODE, 'B3sumVerify.Parse.quiet', *ENTRY, *C2SP),
    ESCAPE + 'transfer': (*escape('issue recheck cost shownText packet Compared linked'),
        DECODE, 'B3sumVerify.Locked.printRun', 'B3sumVerify.Delivery.Settles', 'b3sum_api.output.print_hash_output',
        'b3sum_api.libc.unix.write', *ENTRY, *C2SP),
    ESCAPE + 'short_transfer': (*escape('short_quiet cost shownText packet ShortCompared linked'),
        DECODE, 'B3sumVerify.Locked.shortPrintRun', 'B3sumVerify.Locked.short_stdout',
        'B3sumVerify.Delivery.Settles', 'b3sum_api.output.print_hash_output',
        'b3sum_api.libc.unix.write', *SHORT_ENTRY, *C2SP, *SHORT_STEPS),
    'B3sumVerify.Parse.quiet': ENTRY + (PASSED, 'B3sumVerify.Parse.framed', 'B3sumVerify.Parse.display',
        'B3sumVerify.Parse.grammar', 'B3sumVerify.Parse.Form', 'B3sumVerify.Line.at_limit', 'B3sumVerify.Line.returns',
        'B3sumVerify.Locked.quiet', 'B3sumVerify.quiet_accept_exact', 'CoreDigest.equal', *C2SP),
    'B3sumVerify.Parse.short_quiet': SHORT_ENTRY + C2SP + SHORT_STEPS + (SHORT_PASSED, 'B3sumVerify.Parse.framed',
        'B3sumVerify.Parse.display', 'B3sumVerify.Parse.grammar', 'B3sumVerify.Parse.Form',
        'B3sumVerify.Line.at_limit', 'B3sumVerify.Line.returns', 'B3sumVerify.Locked.short_quiet',
        'B3sumVerify.quiet_accept_exact', 'CoreDigest.equal'),
    'ParseFlow.checked': ('ParseFlow.original', 'ParseFlow.factored', 'LineFlow.Program.round',
                          'LineFlow.Code.expand', 'LineFlow.Tree.valid'),
    'B3sumVerify.Parse.grammar': PARSE_PROOF + PARSE_CALLS,
    'B3sumVerify.Parse.framed': PARSE_JOIN + LINE_PROOF + (CAP, 'B3sumVerify.Line.standard',
        'B3sumVerify.Line.at_limit', 'B3sumVerify.Line.frame', 'B3sumVerify.Parse.readAs'),
    'B3sumVerify.Parse.roundtrip': PARSE_JOIN + ('B3sumVerify.Layout.record', 'B3sumVerify.Parse.text'),
    'B3sumVerify.Parse.display': PARSE_JOIN + ('B3sumVerify.Parse.application',
        'B3sumVerify.parsed_check_line_display_escaped', 'B3sumVerify.parsed_check_line_display_plain',
        'b3sum_api.check.ParsedCheckLine.display_str'),
    'B3sumVerify.Parse.returned': PARSE_JOIN + CHECKED + ('B3sumVerify.Locked.returned', 'CoreDigest.equal'),
    'B3sumVerify.Parse.verdict': PARSE_JOIN + SERIAL_PROOF + CHECKED + ('B3sumVerify.Locked.verdict',),
    'LineFlow.checked': ('LineFlow.original', 'LineFlow.factored', 'LineFlow.Program.round',
                         'LineFlow.Code.expand', 'LineFlow.Tree.valid'),
    'B3sumVerify.Line.exact': LINE_PROOF,
    'B3sumVerify.Line.at_limit': LINE_PROOF + (CAP, 'B3sumVerify.Line.standard', 'B3sumVerify.Line.limit',
        'B3sumVerify.Line.exact', 'B3sumVerify.Line.History.account', 'B3sumVerify.Line.storage',
        'B3sumVerify.Line.frame', 'B3sumVerify.Line.suffix', 'B3sumVerify.Line.record', 'B3sumVerify.Line.text'),
    'B3sumVerify.Line.resumes': (LINE, 'B3sumVerify.Line.returns', 'B3sumVerify.Line.replay',
                                'B3sumVerify.Line.tooLong', 'B3sumVerify.Line.History.account'),
    'B3sumVerify.Line.arbitrary_chunks': (LINE, 'B3sumVerify.Line.returns', 'B3sumVerify.Line.available',
                                         'B3sumVerify.Line.chunks', 'B3sumVerify.Line.frame'),
    'B3sumVerify.Line.fatal': (LINE, 'B3sumVerify.Line.exact', 'B3sumVerify.Line.History.account',
                              'B3sumVerify.Line.storage', 'manifest_api.Services.kind'),
    'CoreDigest.slice': ('actual_api.ct.eq_slice_32', 'CoreDigest.exact_block', 'CoreDigest.eq32'),
    'CoreDigest.equal': ('actual_api.Hash.Insts.CoreCmpPartialEqHash.eq', 'CoreDigest.exact_block',
                         'CoreDigest.quarters', 'CoreDigest.load', 'CoreDigest.le'),
    'Serial.consistent': ('Serial.reference', 'Walk.realized'),
    'B3sumVerify.Locked.no_pool': SERIAL_PROOF + ('Schedule.decision', 'Schedule.threshold'),
    'B3sumVerify.Locked.returned': CHECKED + ('CoreDigest.equal', 'B3sumVerify.report_true_iff'),
    'B3sumVerify.Locked.quiet': SERIAL_PROOF + CHECKED + ('CoreDigest.equal', 'B3sumVerify.quiet_accept_exact'),
    'B3sumVerify.Locked.verdict': SERIAL_PROOF + CHECKED + ('CoreDigest.equal', 'B3sumVerify.report_true_iff'),
    'B3sumVerify.Locked.stdout': DELIVERY + SERIAL + ('B3sumVerify.Locked.digest', 'Serial.hash_with',
        'actual_api.Hash.as_bytes', 'B3sumVerify.Layout.print', 'B3sumVerify.Delivery.of_route'),
    'B3sumVerify.Locked.file_verdict': SERIAL_PROOF + CHECKED + ('B3sumVerify.Locked.verdict',
        'Schedule.decision', 'B3sumVerify.Input.report', 'b3sum_api.file_end.finish_positioned_hash'),
    'Launch.first': ('Launch.inspected', 'Launch.slow', 'Launch.record_step', 'Launch.replace'),
    'Launch.reused': ('Launch.inspected',),
    'Launch.too_early': ('Launch.premature', 'actual_api.convenience.hash'),
    'B3sumVerify.Locked.short_digest': SHORT_PROOF + ('Launch.afterInit_eq', 'Schedule.decision', 'Schedule.threshold'),
    'B3sumVerify.Locked.short_verdict': SHORT_PROOF + CHECKED + ('Launch.afterInit_ok', 'CoreDigest.equal', 'B3sumVerify.report_true_iff'),
    'B3sumVerify.Locked.short_quiet': SHORT_PROOF + CHECKED + ('Launch.afterInit_ok', 'CoreDigest.equal', 'B3sumVerify.quiet_accept_exact'),
    'B3sumVerify.Locked.short_stdout': DELIVERY + SHORT_SERIAL + SHORT_STEPS + ('Launch.afterInit_ok',
        'actual_api.Hash.as_bytes', 'B3sumVerify.Layout.print', 'B3sumVerify.Delivery.of_route'),
    'B3sumVerify.Locked.short_file_verdict': SHORT_PROOF + CHECKED + ('Launch.afterInit_ok',
        'B3sumVerify.Locked.returned', 'B3sumVerify.Input.report', 'b3sum_api.file_end.finish_positioned_hash'),
    'B3sumVerify.Hex.encoded': HEX + ('B3sumVerify.Hex.step', 'B3sumVerify.Hex.split_byte'),
    'B3sumVerify.write_hash_text_c2sp': HEX + ('B3sumVerify.hex_request', 'B3sumVerify.Hex.encoded'),
    'B3sumVerify.Writes.exact_writes': WRITER,
    'B3sumVerify.Stdout.exact_stdout': STDOUT,
    'B3sumVerify.Stdout.failure': STDOUT + ('B3sumVerify.Stdout.flush', 'B3sumVerify.check_poison_exact',
        'B3sumVerify.outbuf_poisoned_refuses_flush', 'B3sumVerify.outbuf_poisoned_refuses_write'),
    'B3sumVerify.Layout.print': PRINT,
    'B3sumVerify.Layout.queued': PRINT + C2SP + ('b3sum_api.hash_slice_32', 'B3sumVerify.hash_on_choice'),
    'B3sumVerify.Delivery.hash_to_stdout': DELIVERY + ('b3sum_api.hash_slice_32',
        'b3sum_api.Args.is_standard_32', 'B3sumVerify.hash_on_choice'),
    'B3sumVerify.Input.printed': DELIVERY + ('B3sumVerify.Input.finish', 'B3sumVerify.Input.promoted',
        'b3sum_api.file_end.finish_positioned_hash', 'b3sum_api.update_from_counted'),
    'B3sumVerify.Input.printable': ('B3sumVerify.Input.printed', 'B3sumVerify.Input.replies',
                                   'B3sumVerify.runtime_consistent'),
    'B3sumVerify.hash_report_c2sp': C2SP + ('b3sum_api.check.emit_checked_result', 'b3sum_api.hash_slice_32'),
    'B3sumVerify.Input.reported': C2SP + ('b3sum_api.file_end.finish_positioned_hash',
                                         'b3sum_api.check.emit_checked_result'),
    'B3sumVerify.Packet.exact_reads': ('b3sum_api.fill_loop.body', 'B3sumVerify.Packet.Reads'),
    'B3sumVerify.emit_blocks_c2sp': ('b3sum_api.output.for_each_output_block_loop.body', 'B3sumVerify.xof'),
    'B3sumVerify.Cache.eof': ('b3sum_api.file_end.cached_then_plain_loop.body', 'B3sumVerify.Cache.Waiting'),
}
# Also check the actual operation, not just the theorems. Do not follow
# theorem bodies in this traversal: proofs can mention comparison models.
EXECUTION = {
    DECODE: DECODE_CALLS,
    LINKED: DECODE_CODE,
    COMPARED: (LINKED, PASSED, *ENTRY, *PARSE_CALLS, *(s for s in DECODE_CODE if s not in PARSE_CALLS)),
    SHORT_COMPARED: (LINKED, SHORT_PASSED, *SHORT_ENTRY, *PARSE_CALLS, *(s for s in DECODE_CODE if s not in PARSE_CALLS)),
    PASSED: ENTRY,
    SHORT_PASSED: SHORT_ENTRY,
    PARSE: PARSE_CALLS + CONSTRUCT,
    LINE: LINE_CALLS,
    'B3sumVerify.Line.standard': (CAP, LINE, *LINE_CALLS),
    'b3sum_api.hash_slice_32': ('B3sumRuntime.use_pool_for', 'B3sumRuntime.b3_hash_with'),
    'B3sumVerify.Locked.checkRun': SERIAL + CHECKED,
    'B3sumVerify.Locked.shortCheckRun': SHORT_SERIAL + CHECKED,
    'B3sumVerify.Locked.printRun': SERIAL + ('actual_api.Hash.as_bytes', 'B3sumRuntime.b3_hash_as_bytes',
        'B3sumVerify.Delivery.emit', 'b3sum_api.output.print_hash_output', 'b3sum_api.libc.unix.write'),
    'B3sumVerify.Locked.shortPrintRun': SHORT_SERIAL + ('actual_api.Hash.as_bytes', 'B3sumRuntime.b3_hash_as_bytes',
        'B3sumVerify.Delivery.emit', 'b3sum_api.output.print_hash_output', 'b3sum_api.libc.unix.write'),
    'actual_api.platform.Platform.detect': ('actual_api.low_byte_u16', 'actual_api.platform.not_initialized',
        'actual_api.core.intrinsics.transmute', 'actual_api.core.sync.atomic.AtomicU16Align2U16.load'),
    'B3sumVerify.Delivery.emit': (
        'b3sum_api.output.print_hash_output', 'b3sum_api.output.write_formatted_line',
        'b3sum_api.output.print_hash_output.closure.Insts.CoreOpsFunctionFnOnceTupleMut5OutBufResultTupleError.call_once',
        'b3sum_api.output.write_hash_text', 'b3sum_api.output.encode_hex_stack_loop.body',
        'b3sum_api.output.encode_hex_stack', 'b3sum_api.output.filepath_to_string',
        'b3sum_api.output.write_all_with',
        'b3sum_api.output.OutBuf.write_bytes', 'b3sum_api.output.OutBuf.check_poison',
        'b3sum_api.output.OutBuf.finish_line', 'b3sum_api.output.OutBuf.flush',
        'b3sum_api.output.write_all_stdout', 'b3sum_api.output.write_all_with_loop.body',
        'b3sum_api.output.write_all_stdout.closure.Insts.CoreOpsFunctionFnMutTupleShared1SliceU8ResultUsizeError.call_mut',
        'b3sum_api.libc.unix.write', 'FileCalls.write', 'FileCalls.makeError',
        'B3sumRuntime.b3_hash_as_bytes', 'B3sumRuntime.path_display', 'B3sumRuntime.escape_terminal_text',
    ),
}


def require_paths(names, declarations, bodies, edges, policy, *, execution=False):
    count = 0
    for root, targets in policy.items():
        missing = set(targets)
        assert targets and len(missing) == len(targets) and root not in missing, root
        if execution:
            assert declarations[root] == 'def'
        # Check the entire closure of the linked operations. The proof
        # must not import the old whole-library or host contract. The
        # operation must not call the specification or witness machines.
        linked = root.startswith(('B3sumVerify.Locked.', 'B3sumVerify.Parse.', ESCAPE))
        parser = execution and root in (PARSE, DECODE)
        decoding = execution and root in (DECODE, LINKED)
        reader = execution and root in (LINE, 'B3sumVerify.Line.standard')
        stack = list(bodies[root])
        seen = {-1}
        while stack and (missing or linked or reader or parser):
            i = stack.pop()
            if i in seen:
                continue
            seen.add(i)
            if i < 0:
                name = names[-2-i]
                if execution and declarations.get(name) == 'thm':
                    continue
                if decoding:
                    assert not name.startswith(('parse_api.check.', 'parse_api.Decoder.decode', 'Serial.', 'Walk.',
                                                'B3sumVerify.Parse.', 'B3sumVerify.Line.')), (root, name)
                if parser:
                    assert not name.startswith(('B3sumVerify.', 'ParseFlow.', 'LineFlow.', 'b3sum_api.',
                                                'Blake3.', 'manifest_api.')), (root, name)
                if execution and (linked or parser):
                    assert not name.startswith(('DecodeFlow.', ESCAPE)) or (
                        root in (COMPARED, SHORT_COMPARED) and name == LINKED), (root, name)
                    assert name != 'B3sumVerify.encodeHex', (root, name)
                if execution and root in (PASSED, SHORT_PASSED, COMPARED, SHORT_COMPARED):
                    # The single-record join may use the reader and the
                    # value adapters, but never the grammar or byte oracle.
                    if name.startswith(('ParseFlow.', 'LineFlow.', 'B3sumVerify.Parse.', 'B3sumVerify.Line.')):
                        assert name in (PASSED, SHORT_PASSED, 'B3sumVerify.Parse.Entry', 'B3sumVerify.Parse.application',
                            'B3sumVerify.Parse.readAs', 'B3sumVerify.Line.standard', 'B3sumVerify.Line.Reader',
                            'B3sumVerify.Line.Buffer'), (root, name)
                if reader:
                    assert not name.startswith(('LineFlow.', 'B3sumVerify.Line.')) or name in (
                        'B3sumVerify.Line.Reader', 'B3sumVerify.Line.Buffer'), (root, name)
                if linked:
                    assert name not in ('B3sumVerify.Blake3Contract', 'B3sumVerify.HostContract'), (root, name)
                    if not execution and root in SHORT_ROOTS:
                        assert name not in ('Serial.Lower', 'Serial.Prefetch', 'Serial.Many',
                                            'Serial.Compression', 'Serial.Acquires'), (root, name)
                    if execution:
                        assert not name.startswith('Blake3.') and name not in (
                            'Serial.reference', 'Walk.exampleOps', 'B3sumVerify.exampleRuntime',
                            'B3sumVerify.c2spDigest', 'B3sumVerify.Layout.record'), (root, name)
                missing.discard(name)
                stack.extend(bodies.get(name, ()))
            else:
                stack.extend(edges[3*i:3*i+3])
        assert not missing, f'{root}: missing dependency paths to {sorted(missing)}'
        count += len(targets)
    return count


def inspect(path, claims, definitions):
    names = {0: ''}
    declarations = {}
    bodies = {}
    # Up to three expression edges. -1 is empty; -2-i references name i.
    edges = array('i')

    def add(kind, item):
        name = names[item['name']]
        assert name and name not in declarations
        assert not item.get('isUnsafe', False) and item.get('safety', 'safe') == 'safe', name
        if kind == 'opaque':
            assert (name in {'System.Platform.getNumBits', 'String.Internal.append', 'Lean.opaqueId',
                             'Aeneas.Std.core.fmt.Formatter'} or
                    name.startswith('Aeneas.Std.wrapped._@.Aeneas.Std.Scalar.Core.')), name
        declarations[name] = kind
        if kind in ('def', 'thm', 'opaque', 'types', 'ctors'):
            bodies[name] = (item['type'], item.get('value', -1))

    with path.open('rb') as stream:
        meta = json.loads(next(stream))['meta']
        assert meta['lean'] == {'version': '4.36.0', 'githash': LEAN}
        assert meta['format']['version'] == '3.1.0'
        for line in stream:
            row = json.loads(line)
            if 'in' in row:
                t = row.get('str') or row['num']
                assert row['in'] not in names
                names[row['in']] = (names[t['pre']]+'.'+str(t.get('str', t.get('i')))).lstrip('.')
            elif 'ie' in row:
                assert row.pop('ie') * 3 == len(edges)
                (tag, e), = row.items()
                a = b = c = -1
                if tag == 'app':
                    a, b = e['fn'], e['arg']
                elif tag == 'const':
                    a = -2 - e['name']
                elif tag == 'proj':
                    a, b = e['struct'], -2 - e['typeName']
                elif tag in ('lam', 'forallE', 'letE'):
                    a, b, c = e['type'], e['body'], e.get('value', -1)
                else:
                    assert tag in ('strVal', 'natVal', 'sort', 'bvar'), tag
                edges.extend((a, b, c))
            elif 'il' not in row:
                (kind, item), = row.items()
                if kind == 'inductive':
                    for part in ('types', 'ctors', 'recs'):
                        for declaration in item[part]:
                            add(part, declaration)
                else:
                    assert kind in ('def', 'thm', 'opaque', 'axiom', 'quot')
                    add(kind, item)
    assert {n for n,k in declarations.items() if k == 'axiom'} == AXIOMS
    assert not {'sorryAx', 'Lean.ofReduceBool', 'Lean.ofReduceNat'} & declarations.keys()
    assert claims and definitions, 'require theorem and definition names'
    for n in claims:
        assert declarations.get(n) == 'thm', n
    for n in definitions:
        assert declarations.get(n) == 'def', n
    proofs = {k: v for k, v in PATHS.items() if k in claims}
    code = {k: v for k, v in EXECUTION.items() if k in definitions}
    graph = names, declarations, bodies, edges
    return dict(lean=meta['lean'], declarations=len(declarations), expressions=len(edges)//3,
                proof_paths=require_paths(*graph, proofs), execution_paths=require_paths(*graph, code, execution=True),
                axioms=sorted(AXIOMS), claims=list(claims), definitions=sorted(set(definitions)))


def replay(path, expected, claims, definitions):
    if not __debug__:
        raise SystemExit('require assertions')
    assert path.is_file() and 0 < path.stat().st_size < 512*1024*1024
    assert sha256(path.read_bytes()).hexdigest() == expected, 'wrong proof digest'
    result = inspect(path, claims, definitions)
    tools = Path(os.environ['LEANBIN']).resolve()
    env = os.environ.copy()
    for name in ('LEAN_PATH', 'LEAN_SRC_PATH', 'LEAN_SYSROOT'):
        env.pop(name, None)
    digests = {}
    for name in CHECKERS:
        tool = tools / name
        msg = subprocess.check_output(['timeout', '-k', '2s', '150s', tool, '--from-export', path.resolve()],
                                      timeout=155, env=env, stderr=subprocess.STDOUT, text=True)
        assert msg.strip() == 'Lean default kernel accepts the solution', (name, msg[-1000:])
        assert sha256(path.read_bytes()).hexdigest() == expected, 'export changed during replay'
        digests[name] = sha256(tool.read_bytes()).hexdigest()
    return result | dict(sha256=expected, size=path.stat().st_size, kernel=digests['leanchecker'], checkers=digests)


def from_policy(path, policy, profile):
    """Exact export and required declarations from the user's trusted policy.

    The digest commits to the types, bodies and their dependencies as well
    as the names. A new export needs a new review even if all names match.
    """
    if not __debug__:
        sys.exit('require assertions')
    assert policy['format'] == 1 and set(policy['axioms']) == AXIOMS
    assert set(policy['exports']) == {'dev', 'release'}
    assert policy['exports']['dev']['sha256'] != policy['exports']['release']['sha256']
    selected = policy['exports'][profile]
    assert path.stat().st_size == selected['size']
    return replay(path, selected['sha256'], policy['claims'], policy['definitions'])


if __name__ == '__main__':
    if len(sys.argv) != 4 or sys.argv[3] not in ('dev','release'):
        sys.exit(__doc__)
    result = from_policy(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()), sys.argv[3])
    print('Accepted Lean terms only:', result['sha256'], result['claims'])
