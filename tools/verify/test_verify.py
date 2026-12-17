"""Completeness and pinning unit tests for b3sum's Lean 4 verification suite."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

VER = Path(__file__).resolve().parent
ROOT = VER.parents[1]
sys.path.insert(0, str(VER))
import certificate
import check
import controls
import core_equality
import decode
import examples
import locked
import manifest
import manifest_lower as ml
import output_lower as lower
import parse_line
import run


class TestB3sumVerify(unittest.TestCase):
    def test_spec_hash_pinned(self):
        spec = VER / 'spec' / 'Blake3.lean'
        self.assertTrue(spec.is_file())
        self.assertEqual(sha256(spec.read_bytes()).hexdigest(), check.SPEC_SHA256)

    def test_cli_matrix_rejects_drift_and_wrong_bytes(self):
        self.assertEqual({p.name for p in (VER / 'fixtures').glob('*.lean')},
                         {'Compare.lean', 'Equal.lean', 'Grammar.lean', 'Escapes.lean'})
        entries = [[n, size, i, j, list(examples.EMPTY) if (n, size, i, j) == (0, 32, 0, 0) else []]
                   for n, size in examples.SIZES for i in range(3) for j in range(4)]
        lines = [json.dumps(row) for row in entries]
        text = '\n'.join(lines)
        self.assertEqual(len(list(examples.matrix(text))), 120)
        for bad in (lines[:-1], lines + lines[:1], lines[1:] + lines[:1], lines[:1] * len(lines),
                    [line.replace('175, 19, 73', '175, 19, 74') for line in lines]):
            with self.assertRaises((ValueError, AssertionError)):
                list(examples.matrix('\n'.join(bad)))
        with tempfile.TemporaryDirectory() as tmp, patch.object(examples.subprocess, 'run') as invoke:
            for wrong in (b'\n', b'extra'):
                invoke.return_value = subprocess.CompletedProcess([], 0, wrong, b'')
                with self.assertRaises(AssertionError):
                    examples.compare(Path('b3sum'), text, Path(tmp), {})
            for code in (1, 124, -9):
                invoke.return_value = subprocess.CompletedProcess([], code, b'', b'')
                with self.assertRaises(AssertionError):
                    examples.compare(Path('b3sum'), text, Path(tmp), {})

    def test_checkfile_comparison_observes_every_bit(self):
        cases = [examples.EMPTY]
        # Build the tests independently of the checker using a 256-bit value.
        little = int.from_bytes(examples.EMPTY, 'little')
        for i in range(256):
            cases.append((little ^ (1 << i)).to_bytes(32, 'little'))
        for i, j in ((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)):
            cases.append((little ^ (1 << (i * 64)) ^ (1 << (j * 64))).to_bytes(32, 'little'))
        lines = [json.dumps([list(c), c == examples.EMPTY]) for c in cases]
        self.assertEqual(examples.candidates('\n'.join(lines)), cases)
        self.assertEqual(len(set(cases)), 263)
        for bad in (lines[:-1], lines + lines[:1], lines[1:], lines[:-1] + [lines[-1].replace('false', 'true')],
                    [lines[0].replace('true', '1')] + lines[1:], lines[:1] * 263):
            with self.assertRaises((AssertionError, ValueError)):
                examples.candidates('\n'.join(bad))

    def test_record_examples_check_limits_following_file_and_status(self):
        rows = {label: (data, out, err) for label, data, out, err in examples.record_cases()}
        self.assertEqual(len(rows), 13)
        for label, n in [('below', 1048575), ('exact', 1048576), ('over', 1048577)]:
            data, out, err = rows[label]
            self.assertEqual(data.index(b'\n') + 1, n)
            self.assertEqual(out, b'b: OK\n')
            self.assertEqual(b'maximum length' in err, n > 1048576)
        self.assertEqual(rows['utf8-64k'][0][65535:65538], '€'.encode())
        self.assertIn(b'Invalid UTF-8', rows['invalid'][2])
        self.assertIn(b'maximum length', rows['invalid-over'][2])
        with tempfile.TemporaryDirectory() as tmp, patch.object(examples.subprocess, 'run') as invoke:
            for code, out, err in [(0, rows['over'][1], rows['over'][2]), (1, b'', rows['over'][2]),
                                   (1, rows['over'][1], b''), (124, rows['over'][1], rows['over'][2])]:
                invoke.side_effect = [subprocess.CompletedProcess([], code, out, err) if key == 'over' else
                                      subprocess.CompletedProcess([], int(bool(e)), o, e) for key, (_, o, e) in rows.items()]
                with self.assertRaisesRegex(AssertionError, 'over'):
                    examples.records(Path('b3sum'), Path(tmp), {})

    def test_grammar_keeps_all_spaces_and_distinguishes_bad_input_from_a_bad_file(self):
        rows = []
        for i, (_, path, flag) in enumerate(examples.NAMES):
            for tagged in (False, True):
                h = examples.EMPTY.hex() if i % 2 == 0 else examples.ABC
                body = 'BLAKE3 (' + path + ') = ' + h if tagged else h + '  ' + path
                for ending in ['', '\n', '\r', '\r\n']:
                    line = (('\\' if flag else '') + body + ending).encode()
                    rows.append(json.dumps([i, tagged, '\r' in ending, '\n' in ending, list(line)]))
        actual = list(examples.valid_lines('\n'.join(rows)))
        self.assertEqual(len(set(actual)), 64)
        self.assertTrue(actual[0][1].endswith(b'   leading  and trailing '))
        self.assertIn('BLAKE3 (q) = r  (\u20ac) = '.encode(), actual[12][1])
        for bad in [rows[1:], rows[:-1], rows + rows[:1], rows[::-1],
                    [rows[0].replace('false', '0', 1)] + rows[1:],
                    [rows[0].replace('32, 32, 32', '32, 32')] + rows[1:]]:
            with self.assertRaises((AssertionError, ValueError)):
                list(examples.valid_lines('\n'.join(bad)))
        invalid = {k: (line, out, err) for k, line, out, err in examples.invalid_lines()}
        self.assertEqual(len(invalid), 36)
        self.assertIn(b'Invalid hash length', invalid['utf8-size'][2])
        self.assertIn(b'Invalid hex', invalid['non-ascii'][2])
        self.assertIn(b'Null character', invalid['decoded-nul'][2])
        self.assertIn(b'Unicode replacement', invalid['decoded-replacement'][2])
        with tempfile.TemporaryDirectory() as tmp, patch.object(examples.subprocess, 'run') as run_cli:
            data, out, err = invalid['cr-cr-lf']
            self.assertTrue(data.endswith(b'\r\r\n'))
            for status, text in [(0, b'a: OK\n'), (1, b'a: FAILED\n')]:
                run_cli.return_value = subprocess.CompletedProcess([], status, text, b'')
                with self.assertRaisesRegex(AssertionError, 'cr-cr-lf'):
                    examples.transcripts(Path('b3sum'), Path(tmp), {}, {}, [('cr-cr-lf', data, out, err)])

    def test_escaped_bytes_and_aliases(self):
        # Effects that would be invisible in an ordinary line-oriented diff.
        self.assertEqual(''.join(map(examples.escape_char, '\r\n\t\\\x1f\x7f\x80\u200f\u2069🦊')),
                         r'\r\n\t\\\x1f\x7f\u{0080}\u{200f}\u{2069}🦊')
        self.assertEqual(examples.escape_char('\u206a'), '\u206a')
        self.assertEqual(len(set(examples.ESCAPES)), 102)
        names = dict(examples.alternate_names())
        self.assertEqual(len(names), 199)
        self.assertEqual(names['a\\n'], r'a\x5cn')
        self.assertEqual(names['x47-/z'], r'x47-\x2fz')
        self.assertEqual(names['u8364-6Z€!'], r'u8364-6Z\u{0020ac}!')
        errors = dict(examples.bad_escapes())
        self.assertEqual(len(errors), 169)
        for cp in range(256):
            digits = bytes([cp]).hex()
            if cp == 0:
                self.assertIn('Null character', errors[r'\x00'])
            elif cp < 128:
                self.assertEqual(names[f'x{cp}-{chr(cp)}z'], f'x{cp}-\\x{digits}z')
            else:
                self.assertEqual(errors[r'p\x' + digits], 'Invalid backslash escape')
        for wire in (r'p\u{0000001}', r'p\x0ø', r'p\u{110000}', r'p\u{dfff}', r'p\x00\!'):
            self.assertEqual(errors[wire], 'Invalid backslash escape')

    def test_escape_matrix_rejects_wrong_marker_label_length_and_digest(self):
        fixtures = []
        for tag in (False, True):
            for i, name in enumerate(('a', '\n')):
                raw = name.encode()
                shown, marker = (b'\\n', b'\\') if i else (b'a', b'')
                digest = (examples.ABC if i else examples.EMPTY.hex()).encode()
                label = marker + shown
                packet = marker + (b'BLAKE3 (' + shown + b') = ' + digest if tag else digest + b'  ' + shown) + b'\n'
                fixtures.append([tag, i, bool(marker), len(packet), list(raw), list(label), list(packet)])
        def run_case(rows):
            return list(examples.escape_vectors('\n'.join(map(json.dumps, rows))))
        with patch.object(examples, 'ESCAPES', ('a', '\n')):
            self.assertEqual([r[-1] for r in run_case(fixtures)], [b'a: OK\n', b'\\\\n: OK\n'] * 2)
            for bad in (fixtures[1:], fixtures[::-1], fixtures + fixtures[:1]):
                with self.assertRaises((AssertionError, ValueError)):
                    run_case(bad)
            for i, value in enumerate([0, True, False, 69, [13], [92, 110], fixtures[0][-1]]):
                rows = [f.copy() for f in fixtures]
                rows[1][i] = value
                with self.subTest(field=i), self.assertRaises(AssertionError):
                    run_case(rows)
            for bad in (True, 1.0, -1, 256):
                rows = [f.copy() for f in fixtures]
                rows[0][-1] = [bad] + fixtures[0][-1][1:]
                with self.assertRaises(AssertionError):
                    run_case(rows)

    def test_record_checks_gate_cli_retention(self):
        payload = b'one host build'
        def build(cmd, *, cwd, env, out, timeout):
            if cmd[0] == 'cargo':
                directory = Path(env['CARGO_TARGET_DIR']) / 'host/release'
                directory.mkdir(parents=True)
                (directory / 'b3sum').write_bytes(payload)
            return ''

        def framed(binary, work, env):
            self.assertEqual(binary.read_bytes(), payload)
            self.assertFalse((work / 'tested-cli').exists())
            return [[label] for label, *_ in examples.record_cases()]

        with tempfile.TemporaryDirectory() as tmp, patch.object(examples, 'compare', return_value=120) as output, \
             patch.object(examples, 'checkfile', return_value=263) as digest, \
             patch.object(examples, 'records') as lines, patch.object(examples, 'grammar') as names, \
             patch.object(examples, 'escapes') as escapes:
            work = Path(tmp)
            args = (build, 'host', 'host', 'release', ROOT, work, Path('/tools'), {})
            lines.side_effect = AssertionError('record mismatch')
            with self.assertRaisesRegex(AssertionError, 'record mismatch'):
                examples.verify(*args)
            self.assertFalse((work / 'tested-cli').exists())
            lines.side_effect = None
            for partial in ([], [['same']] * 13):
                lines.return_value = partial
                with self.assertRaisesRegex(AssertionError, 'incomplete framing'):
                    examples.verify(*args)
                self.assertFalse((work / 'tested-cli').exists())
            lines.side_effect = framed
            names.side_effect = AssertionError('malformed record accepted')
            with self.assertRaisesRegex(AssertionError, 'malformed record accepted'):
                examples.verify(*args)
            self.assertFalse((work / 'tested-cli').exists())
            names.side_effect = None
            for partial in ([[n] for n in range(99)], [['same']] * 100):
                names.return_value = partial
                with self.assertRaisesRegex(AssertionError, 'incomplete parser'):
                    examples.verify(*args)
                self.assertFalse((work / 'tested-cli').exists())
            names.return_value = [[n] for n in range(100)]
            for partial in ([[n] for n in range(9)], [['same']] * 10):
                escapes.return_value = partial
                with self.assertRaisesRegex(AssertionError, 'incomplete escape'):
                    examples.verify(*args)
                self.assertFalse((work / 'tested-cli').exists())
            events = [[n] for n in range(10)]
            def changed(binary, *_):
                binary.write_bytes(payload + b'!')
                return events
            escapes.side_effect = changed
            with self.assertRaisesRegex(AssertionError, 'binary changed'):
                examples.verify(*args)
            self.assertFalse((work / 'tested-cli').exists())
            escapes.side_effect = None
            escapes.return_value = events
            report = examples.verify(*args)
            self.assertEqual(lines.call_args.args[0], escapes.call_args.args[0])
            self.assertEqual(report['examples']['escape_sha256'], sha256((work / 'escapes.json').read_bytes()).hexdigest())
            self.assertEqual(lines.call_args.args[0], names.call_args.args[0])
            self.assertEqual(report['examples']['parse_sha256'], sha256((work / 'parse.json').read_bytes()).hexdigest())
            self.assertEqual(lines.call_args.args[0], output.call_args.args[0])
            self.assertEqual(lines.call_args.args[0], digest.call_args.args[0])
            self.assertEqual(report['examples']['record_sha256'], sha256((work / 'records.json').read_bytes()).hexdigest())
            self.assertEqual(report['cli_sha256'], sha256((work / 'tested-cli').read_bytes()).hexdigest())

    def test_locked_dependency_chain(self):
        locked.lock(ROOT)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ('Cargo.lock', 'Cargo.toml'):
                (root / name).write_bytes((ROOT / name).read_bytes())
            for file, old, new in [('Cargo.lock', pin, '0' * 64) for pin in locked.ARCHIVES.values()] + [
                    ('Cargo.lock', '"blake3-servil-core",', '"other",'),
                    ('Cargo.lock', locked.REGISTRY, 'other'), ('Cargo.toml', locked.VERSION, '0.20.0'),
                    ('Cargo.toml', '"abort"', '"unwind"')]:
                original = (ROOT / file).read_text()
                self.assertIn(old, original)
                (root / file).write_text(original.replace(old, new, 1))
                with self.subTest(old=old), self.assertRaises(AssertionError):
                    locked.lock(root)
                (root / file).write_text(original)

    def test_package_requires_archive_and_unpacked_identity(self):
        with tempfile.TemporaryDirectory() as d:
            reg = Path(d)
            stem = locked.CORE + '-' + locked.VERSION
            archive = reg / 'cache/index' / (stem + '.crate')
            archive.parent.mkdir(parents=True)
            src = reg / 'src/index' / stem / 'src/lib.rs'
            src.parent.mkdir(parents=True)
            src.write_bytes(b'body')
            def pack(paths):
                with tarfile.open(archive, mode='w:gz') as tf:
                    for path in paths:
                        member = tarfile.TarInfo(stem + '/' + path)
                        member.size = 4
                        tf.addfile(member, io.BytesIO(b'body'))
                return sha256(archive.read_bytes()).hexdigest()
            def read():
                return locked.package(reg, 'index', locked.CORE)
            pin = pack(['src/lib.rs'])
            with self.assertRaisesRegex(AssertionError, 'archive'):
                read()
            with patch.dict(locked.ARCHIVES, {locked.CORE: pin}):
                self.assertEqual(read(), {'src/lib.rs': b'body'})
                src.write_bytes(b'other')
                with self.assertRaisesRegex(AssertionError, 'differs'):
                    read()
                src.write_bytes(b'body')
                src.with_name('extra.rs').touch()
                with self.assertRaisesRegex(AssertionError, 'contents'):
                    read()
                src.with_name('extra.rs').unlink()
                for paths in (['src/lib.rs', 'src/lib.rs'], ['src/../src/lib.rs'], ['src//lib.rs']):
                    locked.ARCHIVES[locked.CORE] = pack(paths)
                    with self.assertRaises(AssertionError):
                        read()

    def test_dependency_calls_cannot_drift_to_other_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            app, core, pool = [Path(temp) / p for p in ('app', 'core', 'pool')]
            for p in (app, core, pool):
                p.mkdir()
            impl = ('convenience.hash_with', 'Hash.as_bytes', 'Hash.Insts.CoreCmpPartialEqHash.eq')
            names = [*impl, 'use_pool_for']
            lib = f'/cargo/registry/src/cache/{locked.CORE}-{locked.VERSION}/'
            def methods(folder):
                def method(name):
                    local = name == 'use_pool_for'
                    required = folder == app
                    namespace = ('' if local else 'blake3_servil_core.') if required else (
                        'pool_api.' if local else 'actual_api.')
                    file = 'src/main.rs' if local else (lib if required else '') + 'src/lib.rs'
                    return dict(lean_name=namespace + name, rust_name=name, is_local=local or not required,
                                is_opaque=required, lean_file='FunsExternal_Template.lean' if required else 'Funs.lean',
                                source=dict(file=file, begin_line=5))
                return [method(n) for n in (names if folder == app else impl if folder == core else names[-1:])]
            def check_calls():
                return locked.match_callers(app, core, pool, 'cache')
            for p in (app, core, pool):
                (p / 'translation.json').write_text(json.dumps(dict(functions=methods(p))))
            self.assertEqual(check_calls(), names)
            for key, value in [('is_local', False), ('is_opaque', True), ('rust_name', 'other'),
                               ('source', dict(file='src/lib.rs', begin_line=6))]:
                bodies = methods(core)
                bodies[0][key] = value
                (core / 'translation.json').write_text(json.dumps(dict(functions=bodies)))
                with self.subTest(key=key), self.assertRaises(AssertionError):
                    check_calls()
            (core / 'translation.json').write_text(json.dumps(dict(functions=methods(core) * 2)))
            with self.assertRaises(ValueError):
                check_calls()

    def test_core_profile_delta_checks_operands_and_arm_guard(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / 'dev', Path(d) / 'release'
            for w in (a, b):
                for sub in ('Api', 'Pool'):
                    (w / sub).mkdir(parents=True)
                    (w / sub / 'Types.lean').touch()
                    (w / sub / 'Funs.lean').touch()
                (w / 'Api/Digest.lean').touch()
            dev = ('len - 1#u64\ncore.num.U64.BITS - 1#u32\ni3 - i4\n1#u64 <<< i5\ni6 * i7\n'
                   'degree * CHUNK_LEN\ni3 + ahead\ncounter + i6\nln + rn\n'
                   'tree.TINY * CHUNK_LEN\ntree.SMALL * CHUNK_LEN\ni + i1\n1#u64 <<< 32#i32\n')
            release = ('lift (Std.U64.wrapping_sub len 1#u64)\nlift (Std.U32.wrapping_sub core.num.U64.BITS 1#u32)\n'
                       'lift (Std.U32.wrapping_sub i3 i4)\nlift (Std.U64.wrapping_shl 1#u64 i5)\n'
                       'ok (Std.U64.wrapping_mul i6 i7)\nlift (Std.Usize.wrapping_mul degree CHUNK_LEN)\n'
                       'lift (Std.Usize.wrapping_add i3 ahead)\nlift (Std.U64.wrapping_add counter i6)\n'
                       'lift (Std.Usize.wrapping_add ln rn)\nlift (Std.Usize.wrapping_mul tree.TINY CHUNK_LEN)\n'
                       'lift (Std.Usize.wrapping_mul tree.SMALL CHUNK_LEN)\nok (Std.U16.wrapping_add i i1)\n'
                       'lift (Std.U64.wrapping_shl 1#u64 (IScalar.hcast .U32 32#i32))\n')
            arm, intel = 'aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'
            (a / 'Api/Funs.lean').write_text(dev)
            (b / 'Api/Funs.lean').write_text(release)
            self.assertEqual(locked.profile_delta(a, b, intel)['release_wraps'], 13)
            with self.assertRaises(AssertionError):
                locked.profile_delta(a, b, arm)
            add = '    let i2 ← lift (Std.Usize.wrapping_add CHUNK_LEN 1#usize)'
            (a / 'Api/Funs.lean').write_text(dev + '    let _ ← CHUNK_LEN + 1#usize\n' + add)
            (b / 'Api/Funs.lean').write_text(release + add)
            self.assertTrue(locked.profile_delta(a, b, arm)['prefetch_check'])
            for old, new in [('CHUNK_LEN', 'BLOCK_LEN'), ('counter i6', 'counter i5'),
                             ('U32', 'U64'), ('1#usize', '0#usize'), ('wrapping_shl', 'wrapping_shr')]:
                (b / 'Api/Funs.lean').write_text((release + add).replace(old, new, 1))
                with self.subTest(old=old), self.assertRaises(AssertionError):
                    locked.profile_delta(a, b, arm)

    def test_numbered_namespace_binder_and_zip_warning(self):
        detect = ('def platform.Platform.detect : Result platform.Platform := do\n'
                  '  core.intrinsics.transmute platform.Platform code1\n\n')
        take = ('def platform.Sme2Turn.take\n  (platform : platform.Platform) (sme2_sized : Bool) :\n'
                '  Result platform.Sme2Turn := ok { platform }\n\n')
        run_fn = ('def self_test.run : Result Std.Usize := do\n'
                  '  let (platform, checked) ← self_test.run_checks\n  platform.Platform.record platform\n\n')
        slow_dev = 'def self_test.ensure_slow : Result Unit := do\n  let i ← 1#u64 <<< 32#i32\n\n'
        slow_rel = 'def self_test.ensure_slow : Result Unit := do\n  let i ← lift (Std.U64.wrapping_shl 1#u64 32#i32)\n\n'
        text = ('namespace actual_api\n' + detect + take + run_fn + slow_dev
                + 'let token ← platform.Sme2Turn.take p bit\n'
                + 'let p ← platform.Sme2Turn.impl.platform token\nlet k ← domain.Domain.impl.key d\n'
                + 'let f ← domain.Domain.impl.flags d\n')
        bound = locked.bind(text, arm=False, pool=False, release=False)
        self.assertEqual(bound.count('← actual_api.'), 4)
        self.assertIn('actual_api.platform.Sme2Turn.take p bit', bound)
        self.assertIn('Result actual_api.platform.Sme2Turn', bound)
        self.assertIn('actual_api.platform.Platform.record platform', bound)
        rel_bound = locked.bind(text.replace(slow_dev, slow_rel), arm=False, pool=False, release=True)
        self.assertIn('Std.U64.wrapping_shl 1#u64 (IScalar.hcast .U32 32#i32)', rel_bound)
        for raw in (text * 2, text.replace('impl.flags', 'flags').replace('domain.Domain.', 'other.'), bound,
                    text.replace('transmute platform.Platform', 'transmute Other')):
            with self.assertRaises(AssertionError):
                locked.bind(raw, arm=False, pool=False, release=False)
        with self.assertRaises(AssertionError):
            locked.bind(text, arm=False, pool=False, release=True)
        with self.assertRaises(AssertionError):
            locked.bind(text, arm=True, pool=False, release=False)
        calls = ('core.iter.traits.iterator.Iterator.zip.trait_default\n'
                 'core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next\n') * 2
        warning = '[Warn ] ' + locked.ZIP
        locked.translation(warning, calls, False)
        for msg, raw in ((warning + '\n[Warn ] other', calls), ('partial file', calls),
                         (warning, calls * 2), (warning, calls + ' CoreOpsDropDrop'), (warning, calls + ' axiom x')):
            with self.assertRaises(AssertionError):
                locked.translation(msg, raw, False)

    def test_typed_loads_and_condition_flags(self):
        arm = ['ldp {a0}, {a1}, [{a}]', 'ldp {b0}, {b1}, [{b}]', 'eor {a0}, {a0}, {b0}',
               'eor {a1}, {a1}, {b1}', 'orr {a0}, {a0}, {a1}', 'ldp {a1}, {b0}, [{a}, #16]',
               'ldp {b1}, {t}, [{b}, #16]', 'eor {a1}, {a1}, {b1}', 'eor {b0}, {b0}, {t}',
               'orr {a1}, {a1}, {b0}', 'orr {a0}, {a0}, {a1}', 'cmp {a0}, #0', 'cset {out}, eq']
        intel = ['mov {acc}, qword ptr [{a}]', 'xor {acc}, qword ptr [{b}]']
        for offset in (8, 16, 24):
            intel.extend(['mov {tmp}, qword ptr [{a} + %d]' % offset, 'xor {tmp}, qword ptr [{b} + %d]' % offset,
                          'or  {acc}, {tmp}'])
        intel.extend(['test {acc}, {acc}', 'sete {out}'])
        for code in (arm, intel):
            output = core_equality.loads(code, code is arm)
            self.assertIn('load b 24 (by decide)', '\n'.join(output))
            bad = 'ldp {a0}, {a0}, [{a}]' if code is arm else 'xor {acc}, qword ptr [{a}]'
            for broken in (code[:-1], [bad] + code[1:], code[:-1] + ['setne {out}'],
                           code[:5] + [code[5].replace('16', '17')] + code[6:]):
                with self.assertRaises(AssertionError):
                    core_equality.loads(broken, code is arm)

    def test_runner_matches_checker_pins(self):
        self.assertEqual(run.RUST_COMMIT, check.RUST)
        self.assertEqual(run.LEAN_COMMIT, check.LEAN)
        self.assertEqual(run.AENEAS_TAG, check.AENEAS)

    def test_claims_match_claims_lean(self):
        text = (VER / 'Claims.lean').read_text()
        printed = re.findall(r'^#print axioms (\S+)$', text, flags=re.M)
        self.assertEqual(tuple(printed), check.CLAIMS)
        self.assertEqual(len(set(check.CLAIMS)), len(check.CLAIMS))
        self.assertEqual(len(printed), 354)
        self.assertEqual(len(decode.CLAIMS), 69)
        self.assertEqual(len(decode.DEFINITIONS), 53)
        self.assertEqual(len(parse_line.CLAIMS), 49)
        self.assertEqual(len(parse_line.DEFINITIONS), 63)
        self.assertEqual(len(manifest.CLAIMS), 26)
        self.assertEqual(len(manifest.DEFINITIONS), 35)
        self.assertEqual(len(locked.CLAIMS), 80)
        self.assertEqual(len(locked.DEFINITIONS), 69)
        self.assertEqual(len(locked.CORE_ROOTS), 8)  # PartialEq selector includes three implementations
        self.assertEqual(locked.POOL_ROOTS, ('crate::use_pool_for',))
        self.assertTrue(set(certificate.EXECUTION) <= set(check.DEFINITIONS))
        self.assertIn('B3sumVerify.Locked.verdict', certificate.PATHS)
        self.assertIn('B3sumVerify.Locked.stdout', certificate.PATHS)
        self.assertIn('CoreDigest.eq32', certificate.EXECUTION['B3sumVerify.Locked.checkRun'])
        self.assertIn('actual_api.hash_serial_on', certificate.EXECUTION['B3sumVerify.Locked.printRun'])
        self.assertIn('actual_api.tree.wide', certificate.EXECUTION['B3sumVerify.Locked.checkRun'])
        roots = check.START_FROM + check.OUTPUT_ROOTS
        self.assertEqual(len(roots), len(set(roots)))
        self.assertEqual(len(set(roots)), 40)
        verified = {s.replace('crate::', 'b3sum_api.').replace('::', '.') for s in check.OUTPUT_ROOTS}
        self.assertTrue(verified <= set(check.DEFINITIONS))
        self.assertTrue(verified <= set(certificate.EXECUTION['B3sumVerify.Delivery.emit']))
        self.assertTrue(set(certificate.PATHS) <= set(check.CLAIMS + check.LINUX_CLAIMS))
        self.assertIn('B3sumVerify.Delivery.hash_to_stdout', certificate.PATHS)
        self.assertIn('B3sumVerify.Input.printed', certificate.PATHS)
        self.assertFalse(set(check.OUTPUT_ROOTS) & set(check.OPAQUE))
        extra = (VER / 'LinuxClaims.lean').read_text()
        self.assertEqual(tuple(re.findall(r'^#print axioms (\S+)$', extra, re.M)), check.LINUX_CLAIMS)
        self.assertEqual(len(set(roots + check.LINUX_ROOTS)), 42)
        for arch in ('aarch64', 'x86_64'):
            linux = arch + '-unknown-linux-gnu'
            mac = arch + '-apple-darwin'
            self.assertEqual(check.claims_for(mac), check.CLAIMS)
            self.assertEqual(len(set(check.claims_for(linux))), 362)
            self.assertIn('B3sumVerify.Packet.exact_reads', check.claims_for(mac))
            self.assertIn('B3sumVerify.Cache.eof', check.claims_for(linux))
            self.assertNotIn('B3sumVerify.Cache.eof', check.claims_for(mac))
            self.assertEqual(len(set(check.defs_for(linux))), 315)
            self.assertEqual(len(set(check.defs_for(mac))), 310)
            self.assertIn('b3sum_api.file_end.cached_then_plain_loop.body', check.defs_for(linux))
            self.assertIn('b3sum_api.fill_loop.body', check.defs_for(mac))
            self.assertIn('b3sum_api.file_end.finish_positioned_hash', check.defs_for(mac))
        self.assertEqual(len(check.DEFINITIONS), len(set(check.DEFINITIONS)))
        self.assertIn('b3sum_api.output.for_each_output_block_loop.body', check.DEFINITIONS)
        self.assertIn('Blake3.output', check.DEFINITIONS)

    def test_complete_proof_dag(self):
        files = {p for p in VER.rglob('*.lean') if p.parent not in (VER / 'spec', VER / 'fixtures')}
        expected = {VER / 'B3sum' / f'{key}External.lean' for key in ('Types', 'Funs')}
        generated = {'Api/Types', 'Api/Funs', 'Api/Digest', 'Pool/Types', 'Pool/Funs',
                     'Manifest/FlowCheck', 'Manifest/Types', 'Manifest/Funs', 'Parse/FlowCheck', 'Parse/Types', 'Parse/Funs',
                     'Decode/Plan', 'Decode/Types', 'Decode/Funs'}
        for target in ('aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'):
            modules, deps = check.plan(target)
            self.assertEqual(deps, {'B3sum/Funs', 'Api/Funs', 'Pool/Funs', 'Manifest/FlowCheck', 'Manifest/Funs',
                                    'Parse/FlowCheck', 'Parse/Funs', 'Decode/Plan', 'Decode/Funs'})
            ready = {'Aeneas', 'Blake3', 'B3sum/Funs'}
            built = dict.fromkeys(x for group in check.GENERATED[1:] for x in group)
            for name in ('Checked', *built, *modules):
                self.assertNotIn(name, ready)
                if name not in generated:
                    path = locked.lean_root(VER, name, target) / (name + '.lean')
                    expected.add(path)
                    deps = re.findall(r'^(?:public )?import ([\w.]+)', path.read_text(), re.M)
                    self.assertTrue({s.replace('.', '/') for s in deps} <= ready, name)
                ready.add(name)
        self.assertSetEqual(files, expected)

    def test_fault_dependencies_are_fresh_and_complete(self):
        mac, linux = 'aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'
        self.assertEqual(check.proof_order(mac), check.MODULES)
        self.assertEqual(check.proof_order(linux), check.MODULES + check.LINUX_MODULES)
        with self.assertRaises(AssertionError):
            check.proof_order(mac, 'LinuxRead')
        self.assertEqual(check.proof_order(linux, 'LinuxEof'), ('Contract', 'Capped', 'LinuxRead', 'LinuxEof'))
        self.assertEqual(check.proof_order(mac, 'Packet'), ('Contract', 'Packet'))
        for target in (mac, linux):
            self.assertEqual(check.plan(target, 'Compare')[1], {'Api/Funs'})
            self.assertEqual(check.plan(target, 'Schedule')[1], {'Pool/Funs'})
            self.assertEqual(check.plan(target, 'Join')[1], {'B3sum/Funs', 'Api/Funs', 'Pool/Funs'})
            for _, _, _, _, mod, _ in controls.cases_for(target):
                order, prelude = check.plan(target, mod)
                self.assertEqual(order[-1], mod)
                ready = {'Aeneas', 'Blake3', 'Checked', *prelude}
                for m in order:
                    src = locked.lean_root(VER, m, target) / f'{m}.lean'
                    imports = re.findall(r'^(?:public )?import ([\w.]+)', src.read_text(), re.M)
                    self.assertTrue({s.replace('.', '/') for s in imports} <= ready)
                    ready.add(m)

    def test_ci_and_docs_match_the_suite(self):
        ci = (ROOT / '.github/workflows/ci.yml').read_text().split('  verify_lean:', 1)[1]
        self.assertIn('python3 tools/verify/test_verify.py', ci)
        self.assertIn('python3 tools/verify/run.py --jobs 3 --controls --compact --out-dir "$RUNNER_TEMP/b3sum-check"', ci)
        self.assertIn('python3 tools/smoke_user_env.py "$RUNNER_TEMP/b3sum-check/b3sum"', ci)
        target = 'x86_64-unknown-linux-gnu'
        self.assertIn(f'{len(controls.cases_for(target))} fault controls', ci)
        for file in (ROOT / 'README.md', VER / 'README.md', ROOT / 'QUALITY.md'):
            text = file.read_text()
            self.assertIn(f'{len(check.CLAIMS)} claims', text)
            self.assertIn(f'{len(controls.cases_for("aarch64-apple-darwin"))} planted', text)
            self.assertIn(f'{len(check.claims_for(target))} claims', text)
            self.assertIn(f'{len(controls.cases_for(target))} planted', text)

    def test_no_sorry_or_axiom_in_proofs(self):
        for p in sorted(VER.rglob('*.lean')):
            if p.parent.name == 'spec':
                continue
            body = p.read_text()
            self.assertNotRegex(body, r'\b(?:sorry|sorryAx|admit|native_decide|run_cmd|Lean\.ofReduceBool)\b', str(p))
            self.assertNotRegex(body, r'(?m)^\s*(?:axiom|opaque|unsafe|#exit)\b|debug\.skipKernelTC', str(p))

    def test_line_extraction_and_evidence(self):
        root = 'manifest_api.check.read_check_line_bounded'
        for target in ('aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'):
            self.assertIn('LineFlow.checked', check.claims_for(target))
            self.assertIn('B3sumVerify.Line.exact', check.claims_for(target))
            self.assertIn(root, check.defs_for(target))
            self.assertIn(root + '_loop.body', certificate.EXECUTION[root])
            self.assertIn('manifest_api.alloc.io.buf_read.BufRead.consume', certificate.EXECUTION[root])
            for module in ('Scan', 'Step', 'Record', 'Stream'):
                _, generated = check.plan(target, 'Manifest/' + module)
                self.assertEqual(generated, {'Manifest/Funs', 'Manifest/FlowCheck'})
            faults = {c[0] for c in controls.cases_for(target) if c[4].startswith('Manifest/')}
            self.assertTrue({'line_lf', 'line_inclusive', 'line_interrupted', 'line_invalid',
                             'line_consume', 'line_cap'} <= faults)

    def test_parser_is_covered_in_both_profiles_and_every_slice(self):
        parse = 'parse_api.check.parse_check_line'
        end = 'B3sumVerify.Parse.'
        for target in ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin'):
            self.assertIn(end + 'grammar', check.claims_for(target))
            self.assertIn('ParseFlow.checked', check.claims_for(target))
            self.assertIn(parse + '_loop.body', check.defs_for(target))
            for root in ('framed', 'roundtrip', 'display', 'returned', 'verdict', 'quiet'):
                self.assertIn(parse, certificate.PATHS[end + root])
            for site in (parse, certificate.LINE, 'b3sum_api.check.ParsedCheckLine.display_str',
                         'B3sumVerify.Locked.checkRun', 'actual_api.ct.eq_32', 'actual_api.tree.hash'):
                self.assertIn(site, certificate.EXECUTION[end + 'Passed'])
                self.assertIn(site, certificate.PATHS[end + 'quiet'])
            for key in ('parse_api.check.hex_half_byte', 'parse_api.output.is_terminal_hazard',
                        'parse_api.visit', 'parse_api.Decoder.decode', parse + '_loop.body', *certificate.CONSTRUCT):
                self.assertIn(key, certificate.EXECUTION[parse])
            for mod in parse_line.PROOFS:
                _, needed = check.plan(target, mod)
                self.assertTrue({'Parse/FlowCheck', 'Parse/Funs', 'Api/Funs'} <= needed)
            cases = [c for c in controls.cases_for(target) if c[4].startswith('Parse/')]
            self.assertGreaterEqual(len(cases), 10)
            self.assertEqual({c[-1] for c in cases}, {'dev', 'release'})

    def test_both_loops_and_all_error_callbacks_reach_the_joint_comparison(self):
        self.assertEqual(decode.ROOTS, ('crate::check::unescape',))
        self.assertEqual(decode.ROOTS, parse_line.CUTS)
        self.assertTrue(set(decode.ROOTS).isdisjoint(check.OPAQUE))
        self.assertEqual(len(set(certificate.DECODE_BODIES)), 12)
        self.assertEqual(sum('.closure' in n for n in certificate.DECODE_BODIES), 6)
        for root in (certificate.DECODE, certificate.LINKED, certificate.COMPARED):
            self.assertTrue(set(certificate.DECODE_BODIES) <= set(certificate.EXECUTION[root]) | {root})
        for item in (certificate.LINE, 'parse_api.Decoder.decode', certificate.PARSE, certificate.LINKED,
                     'actual_api.tree.hash', 'actual_api.ct.eq_32', 'decode_api.core.char.methods.Char.from_u32'):
            self.assertIn(item, certificate.EXECUTION[certificate.COMPARED])
        for item in ('b3sum_api.libc.unix.write', 'B3sumVerify.Escape.issue', 'B3sumVerify.Escape.recheck',
                     certificate.DECODE, certificate.PARSE, certificate.COMPARED, certificate.LINE, 'Blake3.blake3'):
            self.assertIn(item, certificate.PATHS['B3sumVerify.Escape.transfer'])
        for mod in decode.PROOFS:
            for arch in ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin'):
                self.assertTrue({'Parse/FlowCheck', 'Parse/Funs', 'Api/Funs', 'Decode/Plan', 'Decode/Funs'}
                                <= check.plan(arch, mod)[1])
        self.assertIn('DecodeFlow.Code.expand', certificate.PATHS['DecodeFlow.checked'])

    def test_decoder_keeps_control_characters_and_the_rust_shift_count(self):
        raw = "let o ← core.str.Str.find Char.Insts.CoreStrPatternPattern path '\\'\n"
        for i, (code, value) in enumerate(zip('nrt\\', '\n\r\t\\', strict=True)):
            raw += ' ' * (6+2*i) + f"if c = '{code}'\n"
            raw += ' ' * (6+2*i) + 'then\n'
            raw += ' ' * (8+2*i) + f"let unescaped2 ← alloc.string.String.push unescaped1 '{value}'\n"
        for n in (4, 3):
            dev = raw + f'let i ← cp <<< {n}#i32\n'
            rel = raw + f'let i ← lift (Std.U32.wrapping_shl cp {n}#i32)\n'
            expected = raw.replace("'\\'", '(Char.ofNat 92)').replace("'\r'", '(Char.ofNat 13)')
            expected = expected.replace("'\n'", '(Char.ofNat 10)').replace("'\t'", '(Char.ofNat 9)')
            self.assertEqual(decode.bind(dev, 'dev', n), expected + dev[len(raw):])
            cast = f'(IScalar.hcast .U32 {n}#i32)'
            self.assertEqual(decode.bind(rel, 'release', n), expected + rel[len(raw):].replace(f'{n}#i32', cast))
            for wrong in (dev, rel + rel, rel.replace('\r', '\n'), rel.replace('\r', '\t'), rel.replace('i32', 'u32'),
                          rel.replace('path ', 'rest '), rel.replace('push ', 'push_str '), rel.replace('cp ', 'n '),
                          rel.replace("'r'", "'n'"), rel.replace('c =', 'd ='), rel.replace('i32', 'i64'), rel + '\r'):
                with self.assertRaises(AssertionError):
                    decode.bind(wrong, 'release', n)
            with self.assertRaises(AssertionError):
                decode.bind(rel, 'release', n+1)

    def test_decoder_call_must_match_the_transparent_body_and_both_loops(self):
        def method(lean, path, line, key):
            return dict(lean_name=lean, rust_name='b3sum::check::' + path, def_id=key,
                        source=dict(file='src/check.rs', begin_line=line, end_line=line+1),
                        lean_file='Funs.lean', is_local=True, is_opaque=False)

        symbols = certificate.DECODE_BODIES
        entry = method('decode_api.check.unescape', 'unescape', 28, 12)
        byte = method('decode_api.check.hex_half_byte', 'hex_half_byte', 10, 43)
        local = [byte]
        for i in reversed(range(6)):
            tag = '{closure' + ('#' + str(i) if i else '') + '}'
            path = 'unescape::{impl core::ops::function::FnOnce for b3sum::check::unescape::' + tag + '}::call_once'
            local.append(method(symbols[6-i], path, 50+i, 70+i))
        for i, name in enumerate(symbols[7:11]):
            loop = dict(id=1-i//2, pos=[0]*(2-i//2), is_body=i%2 == 0)
            local.append(dict(entry, lean_name=name, loop=loop, parent_lean_name=entry['lean_name']))
        local.append(entry)
        meta = dict(crate='b3sum', charon_version=check.CHARON, aeneas_version=check.AENEAS,
                    functions=local, globals=[])
        caller = dict(functions=[dict(entry, lean_name='check.unescape', is_opaque=True,
                                      lean_file='FunsExternal_Template.lean'),
                                 dict(byte, lean_name='parse_api.check.hex_half_byte')])
        self.assertEqual(tuple(decode.methods(meta, caller)), symbols)
        for original, wrong in [(entry, dict(is_opaque=True)), (local[1], dict(rust_name=entry['rust_name'])),
                                (local[4], dict(is_local=False)), (local[8], dict(def_id=43)),
                                (local[7], dict(loop=local[10]['loop'])), (local[9], dict(lean_file='Stub.lean')),
                                (caller['functions'][0], dict(source=byte['source'])),
                                (caller['functions'][1], dict(is_opaque=True))]:
            with self.subTest(change=wrong), patch.dict(original, wrong), self.assertRaises(AssertionError):
                decode.methods(meta, caller)

    def test_decoder_delta_requires_actual_operands_and_error_type(self):
        ty = ('inductive err.Error where\n| Io : core.io.error.Error → err.Error\n'
              '| Msg : String → err.Error\n\n')
        src = '@[discriminant isize]\n' + ty
        self.assertIn('abbrev err.Error.Msg := parse_api.err.Error.Msg', decode.types(src, ty))
        for a, b in [(src * 2, ty), (src, ty + ty), (src, ty.replace('String', 'Char')),
                     (src.replace('Io', 'IO'), ty), (src.replace('Msg', 'Ok'), ty)]:
            with self.assertRaises(AssertionError):
                decode.types(a, b)
        dev = ('b - 48#u8\n' + 'b - 97#u8\ni + 10#u8\n' * 2 + 'cp <<< 4#i32\ni1 - 1#usize\ni + 1#usize\n'
               '16#u8 * val\ni7 + val1\nlet i5 ← val1 + 1#usize')
        rel = ('lift (Std.U8.wrapping_sub b 48#u8)\n' +
               'lift (Std.U8.wrapping_sub b 97#u8)\nlift (Std.U8.wrapping_add i 10#u8)\n' * 2 +
               'lift (Std.U32.wrapping_shl cp (IScalar.hcast .U32 4#i32))\nlift (Std.Usize.wrapping_sub i1 1#usize)\n'
               'lift (Std.Usize.wrapping_add i 1#usize)\nlift (Std.U8.wrapping_mul 16#u8 val)\n'
               'lift (Std.U8.wrapping_add i7 val1)\nlet i5 ←\n' + ' ' * 30 + 'lift (Std.Usize.wrapping_add val1 1#usize)')
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / 'a', Path(tmp) / 'b'
            for path, text in [(a, dev), (b, rel)]:
                path.mkdir()
                (path / 'Funs.lean').write_text(text)
                (path / 'Types.lean').write_text(src)
            self.assertEqual(decode.profile_delta(a, b), {'release_wraps': 11})
            for old, new in [('4#i32', '3#i32'), ('IScalar.hcast .U32', 'IScalar.hcast .U64'),
                             ('i7 val1', 'val1 i7'), ('_add val1', '_sub val1'), ('i 1#usize', 'i 2#usize'),
                             ('_shl cp', '_shr cp'), ('16#u8', '15#u8'), ('let i5', 'let  i5')]:
                (b / 'Funs.lean').write_text(rel.replace(old, new))
                with self.subTest(old=old), self.assertRaises(AssertionError):
                    decode.profile_delta(a, b)

    def test_decoder_inner_exit_keeps_the_complete_invalid_scalar_cleanup(self):
        # Digit failure and invalid scalar leave by different routes. In
        # particular, an invalid scalar must still end the nine locals
        # between the inner and outer loops, not jump straight to return.
        d = decode.lower
        from types import SimpleNamespace
        tmp = SimpleNamespace(k=91, ret='ret', pack=[{'Assign': 'none'}, {'Assign': 'some'}],
                              restore={'Assign': 'recover'}, select={'scrutinee': 'tag'})
        def fixture():
            labels = iter(range(200))
            def step(kind):
                return dict(id=next(labels), span=1, comments_before=[], kind=kind)
            def switch(*arms):
                return step({'Switch': {'branches': [dict(statements=a) for a in arms]}})
            def ends():
                return [step({'StorageDead': k}) for k in range(4)]
            failed = [step({'Call': {'dest': tmp.ret}}), *ends(), step({'Break': 0})]
            more = [switch([], failed), step({'Continue': 0})]
            stop = [*ends(), switch([], [step({'Assign': 'bad'}), step({'Break': 0})]), step({'Continue': 1})]
            return [step({'Loop': dict(statements=[switch(stop, more)])}),
                    *(step({'StorageDead': k}) for k in range(20, 29)), step({'Break': 0})]

        for change in ('none', 'omit', 'swap', 'continue', 'label', 'move', 'forget', 'wrong-tag'):
            seq = fixture()
            before = d.encode(seq)
            d.carry(seq, tmp, d.Fresh(seq))
            done, failed = d.arms(seq[-1])
            bad = d.scalar_error(done)
            self.assertEqual([s['kind'] for s in bad[-10:-1]], [{'StorageDead': k} for k in range(20, 29)])
            self.assertEqual(done[-1]['kind'], {'Continue': 0})
            self.assertEqual(failed[0]['kind'], tmp.restore)
            if change == 'none':
                d.distinct(seq)
                d.uncarry(seq, tmp)
                self.assertEqual(d.encode(seq), before)
                continue
            if change == 'omit':
                del bad[-10:-1]
            elif change == 'swap':
                bad[-2], bad[-3] = bad[-3], bad[-2]
            elif change == 'continue':
                done[-1]['kind'] = {'Continue': 1}
            elif change == 'label':
                bad[-3]['id'] = failed[0]['id']
            elif change == 'move':
                failed[0]['kind'] = {'Assign': 'wrong destination'}
            elif change == 'forget':
                failed[1]['kind'] = {'StorageDead': 0}
            else:
                d.inner_parts(seq)[-1][-2]['kind'] = tmp.pack[0]
            with self.subTest(change=change), self.assertRaises(AssertionError):
                d.distinct(seq)
                d.uncarry(seq, tmp)
        with self.assertRaises(AssertionError):
            d.load(b'{"id":0,"id":1}')

    def test_parser_keeps_char_arguments_distinct(self):
        calls = [('contains', 'utf8_path', '\0'), ('contains', 'utf8_path', '@'),
                 ('strip_suffix', 'line', '\n'), ('strip_suffix', 'line1', '\r'), ('strip_prefix', 'line2', '\\')]
        raw = '\n'.join(f"core.str.Str.{op} Char.Insts.CoreStrPatternPattern {src} '{ch}'" for op, src, ch in calls)
        expected = '\n'.join(f'core.str.Str.{op} Char.Insts.CoreStrPatternPattern {src} (Char.ofNat {code})'
                             for (op, src, _), code in zip(calls, [0, 65533, 10, 13, 92], strict=True))
        escape = parse_line.characters
        self.assertEqual(escape(raw, '@'), expected)
        self.assertEqual(escape(raw.replace("'@'", "'$'"), '$'), expected)
        for bad in (raw + "\n-- '@'", raw.replace('\r', '\n'), raw.replace('line1', 'line'),
                    raw.replace('contains', 'strip_suffix'), raw.replace('\0', '@'), raw.replace('@', 'x'),
                    raw + "\nif x = '\\'", raw.replace('Char.Insts', 'Other.Insts', 1)):
            with self.assertRaises(AssertionError):
                escape(bad, '@')

    def test_parser_requires_all_exits_to_share_the_whole_continuation(self):
        def op(number, kind):
            return dict(id=number, span={'col': 4}, kind=kind, comments_before=[])

        def branch(a, b):
            blocks = [{'statements': seq} for seq in (a, b)]
            return [op(101, {'Switch': {'branches': blocks}})]

        # Four distinct return sites; the only allowed differences between
        # their suffixes and the continuation are *statement labels*.
        def sample():
            leaves = [[op(i, {'StorageDead': 33}), op(i+1, 'Return')] for i in (2, 4, 6, 8)]
            tree = branch(branch(*leaves[:2]), branch(*leaves[2:]))
            return ([], tree, [op(41, {'StorageDead': 33}), op(42, 'Return')]), leaves

        p = parse_line.lower
        with patch.object(p, 'parts', side_effect=lambda x: x):
            for damage in ('live', 'span', 'call', 'order', 'drop', 'duplicate'):
                x, leaves = sample()
                if damage == 'live':
                    leaves[1][0]['kind'] = {'StorageLive': 33}
                elif damage == 'span':
                    leaves[0][0]['span']['col'] += 1
                elif damage == 'call':
                    x[2][0]['kind'] = {'Call': {}}
                elif damage == 'order':
                    leaves[2].reverse()
                elif damage == 'drop':
                    del leaves[3][0]
                else:
                    leaves[2][-1]['id'] = leaves[0][-1]['id']
                with self.subTest(damage=damage), self.assertRaises(AssertionError):
                    p.factor(x)
            before, _ = sample()
            x, leaves = sample()
            self.assertEqual(p.factor(x), [3, 5, 7, 9])
            self.assertTrue(all(len(b) == 1 for b in leaves))
            p.recover(x, before)
            self.assertEqual(x, before)
            p.factor(x)
            leaves[3][0]['kind'] = {'Continue': 0}
            with self.assertRaises(AssertionError):
                p.recover(x, before)

    def test_parser_constructor_requires_the_real_locked_crate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            core, app = root / 'Api', root / 'Parse/raw'
            for folder in (core, app):
                folder.mkdir(parents=True)
            for folder in (core, app):
                local = folder == core
                scope = 'actual_api.' if local else 'blake3_servil_core.'
                origin = '' if local else f'/cargo/registry/src/index/{locked.CORE}-{locked.VERSION}/'
                record = dict(lean_file='Funs.lean' if local else 'FunsExternal_Template.lean', is_local=local,
                              source=dict(file=origin + 'src/lib.rs', begin_line=11))
                data = {'globals': [dict(record, lean_name=scope+'OUT_LEN', rust_name='core::OUT_LEN')],
                        'functions': [dict(record, lean_name=scope+'Hash.Insts.CoreConvertFromArrayU832.from',
                                           rust_name='core::impl::from', is_opaque=not local)]}
                (folder / 'translation.json').write_text(json.dumps(data))
            self.assertEqual(len(parse_line.match_library(root, 'index')), 2)
            original = (core / 'translation.json').read_bytes()
            for table, key, bad in [('globals', 'is_local', False), ('globals', 'rust_name', 'OTHER'),
                                    ('functions', 'source', dict(file='src/lib.rs', begin_line=12)),
                                    ('functions', 'is_opaque', True), ('functions', 'lean_file', 'Stub.lean')]:
                changed = json.loads(original)
                changed[table][0][key] = bad
                (core / 'translation.json').write_text(json.dumps(changed))
                with self.subTest(table=table, key=key), self.assertRaises(AssertionError):
                    parse_line.match_library(root, 'index')

    def test_parser_profile_checks_delimiter_and_operand_spacing(self):
        dev = 'h = "  "\nthen let i ← b - 48#u8\n         ok\n' + 'b - 97#u8\ni + 10#u8\n' * 2
        dev += '16#u8 * val\ni1 + val1\n2#usize * i1\n'
        rel = 'h = "  "\nthen\n      let i ← lift (Std.U8.wrapping_sub b 48#u8)\n      ok\n'
        rel += 'lift (Std.U8.wrapping_sub b 97#u8)\nlift (Std.U8.wrapping_add i 10#u8)\n' * 2
        rel += ('lift (Std.U8.wrapping_mul 16#u8 val)\nlift (Std.U8.wrapping_add i1 val1)\n'
                'lift (Std.Usize.wrapping_mul 2#usize i1)\n')
        with tempfile.TemporaryDirectory() as tmp:
            d, r = Path(tmp) / 'dev', Path(tmp) / 'release'
            for path, text in [(d, dev), (r, rel)]:
                path.mkdir()
                (path / 'Funs.lean').write_text(text)
                (path / 'Types.lean').touch()
            self.assertEqual(parse_line.profile_delta(d, r), {'release_wraps': 8})
            for a, b in [('"  "', '" "'), ('16#u8', '15#u8'), ('i1 val1', 'val1 i1'),
                         ('wrapping_sub', 'wrapping_add'), ('2#usize', '2#u8')]:
                (r / 'Funs.lean').write_text(rel.replace(a, b))
                with self.assertRaises(AssertionError):
                    parse_line.profile_delta(d, r)

    def test_line_suffix_round_trip(self):
        def example():
            # Two arms join, then share a consume using the count, not the capacity.
            a, b = [], [{'kind': {'StorageDead': 3}}]
            return [{'kind': {'Switch': {'branches': [{'statements': a}, {'statements': b}]}}},
                    {'kind': {'Call': {'count': 28}}}, {'kind': {'StorageDead': 51}}]

        for damage in (None, 'operand', 'cleanup', 'order'):
            seq = example()
            ml.distribute(seq, 0, 2)
            left, right = ml.arms(seq[0])
            self.assertEqual((len(seq), len(left), len(right)), (1, 2, 3))
            if not damage:
                ml.collect(seq, 0, 2)
                self.assertEqual(seq, example())
                continue
            if damage == 'operand':
                right[1]['kind']['Call']['count'] = 3
            elif damage == 'cleanup':
                left[-1]['kind']['StorageDead'] = 28
            else:
                left.reverse()
            with self.assertRaises(AssertionError):
                ml.collect(seq, 0, 2)

    def test_line_marker_is_fresh_typed_and_cannot_be_observed(self):
        def enum(name, variants):
            path = None
            for part in name.split('::'):
                path = dict(Untagged=dict(parent=path, elem=dict(Ident=[part, 0])))
            return dict(item_meta=dict(name=path, is_local=False), kind=dict(Enum=[
                dict(id=i, name=v, fields=[] if v == 'None' else [{}], discriminant={'Signed': ['Isize', str(i)]})
                for i, v in enumerate(variants)]))

        def stmt(kind):
            return dict(span={}, id=1, kind=kind, comments_before=[])

        decls = [enum('core::result::Result', ('Ok', 'Err')), enum('core::option::Option', ('None', 'Some'))]
        doc = dict(translated=dict(type_decls=decls))
        option = dict(Untagged=dict(Adt=dict(id=1, generics=dict(types=['payload']))))
        adt = dict(id=0, generics=dict(types=[option, 'error']))
        output = dict(Untagged=dict(Adt=adt))
        locs = [dict(index=0, ty=output, borrowck_constraints=[], drop_flag_for=None), dict(index=1)]
        code = [stmt(dict(StorageLive=0)), stmt(dict(Loop={}))]
        body = []
        with patch.object(ml, 'method', return_value=(locs, code, 1, body)):
            slot, tag, switch = ml.internal(doc, 2)
            self.assertEqual((slot['index'], slot['ty']), (2, option))
            self.assertEqual(tag[1]['Assign'][1]['Aggregate'][0]['Adt'][1], 0)
            self.assertEqual(tag[2]['Assign'][1]['Aggregate'][1], [dict(Move=tag[1]['Assign'][0])])
            self.assertEqual([n for _, n in switch['branches']], [0, 1])
            self.assertEqual(switch['scrutinee']['Discriminant']['kind'], dict(Local=0))
            locs.append(slot)
            body.extend(stmt(k) for k in tag + [dict(Break=0)])
            arms = [dict(statements=[]), dict(statements=[])]
            code.append(stmt(dict(Switch=dict(data=switch, branches=arms))))
            code.append(stmt('Return'))
            syntax = ml.program(doc, 2, {}, factored=True)
            self.assertIn('.mark', syntax)
            self.assertIn('.inspect', syntax)
            # A changed selector cannot be treated as the silent marker test.
            switch['branches'][0][1] = 1
            with self.assertRaises(AssertionError):
                ml.program(doc, 2, {}, factored=True)
            switch['branches'][0][1] = 0
            for hidden in [dict(Local=0), dict(Local=2), dict(StorageDead=0)]:
                body.insert(-1, stmt(dict(Call={'args': [hidden]})))
                with self.assertRaises(AssertionError):
                    ml.program(doc, 2, {}, factored=True)
                body.pop(-2)
            tag[2]['Assign'][1]['Aggregate'][0]['Adt'][1] = 1
            with self.assertRaises(AssertionError):
                ml.program(doc, 2, {}, factored=True)
            decls[0]['kind']['Enum'][0]['name'] = 'Err'
            with self.assertRaises(AssertionError):
                ml.internal(doc, 2)

    def test_reader_binding_and_delta(self):
        types = ('@[discriminant isize, rust_type "core::io::error::ErrorKind"]\n'
                 'inductive core.io.error.ErrorKind where\n| Interrupted\n'
                 '@[discriminant isize]\ninductive err.Error where\n| Msg')
        self.assertEqual(manifest.bind_types(types), types.replace('discriminant isize, ', '')
                         .replace('@[discriminant isize]\n', ''))
        for bad in [types + '\n@[discriminant usize]', types.replace('err.Error', 'other.Error'),
                    types.replace('isize', 'i32')]:
            with self.assertRaises(AssertionError):
                manifest.bind_types(bad)
        dev = 'namespace manifest_api\ntupled_args + 1#usize\nlet i3 ← max_bytes - i2\nif take > i3'
        rel = ('namespace manifest_api\nok (Std.Usize.wrapping_add tupled_args 1#usize)\n'
               'let i3 ← lift (Std.Usize.wrapping_sub max_bytes i2)\nif take > i3')
        with self.assertRaises(AssertionError):
            manifest.bind(manifest.bind(dev))
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / 'dev', Path(tmp) / 'release'
            for path, text in [(a, dev), (b, rel)]:
                path.mkdir()
                (path / 'Types.lean').write_text(manifest.bind_types(types))
                (path / 'Funs.lean').write_text(manifest.bind(text))
            self.assertEqual(manifest.profile_delta(a, b), {'release_wraps': 2})
            for old, new in [('1#usize', '0#usize'), ('max_bytes i2', 'i2 max_bytes'), ('>', '>='),
                             ('wrapping_sub', 'wrapping_add'), ('Usize.', 'U64.')]:
                (b / 'Funs.lean').write_text(manifest.bind(rel.replace(old, new)))
                with self.assertRaises(AssertionError):
                    manifest.profile_delta(a, b)

    def test_controls_match_unique_source_lines(self):
        names = set()
        modules = set()
        profiles = set()
        self.assertEqual(len(controls.cases_for('aarch64-apple-darwin')), 123)
        self.assertEqual(len(controls.DECODE_CONTROLS), 11)
        self.assertEqual(len(controls.LINE_CONTROLS), 12)
        self.assertEqual(len(controls.PARSE_CONTROLS), 13)
        for name, rel, old, new, mod, prof in controls.cases_for('x86_64-unknown-linux-gnu'):
            self.assertNotIn(name, names)
            names.add(name)
            self.assertIn(mod, check.MODULES + check.LINUX_MODULES)
            self.assertEqual(mod in check.LINUX_MODULES, name in {c[0] for c in controls.LINUX_CONTROLS})
            self.assertIn(prof, ('dev', 'release'))
            self.assertNotEqual(old, new)
            modules.add(mod)
            profiles.add(prof)
            if rel.startswith('core/'):
                # The offline unit suite precedes Cargo fetch. The locked
                # source is authenticated and uniquely matched in extract.
                self.assertIn(mod, (*locked.PROOFS, 'Parse/Construct'))
                self.assertRegex(rel, r'^core/src/[a-z_]+\.rs$')
            else:
                self.assertEqual((ROOT / rel).read_text().count(old), 1, f'{name} in {rel}')
        self.assertEqual(modules, {'Dispatch', 'Output', 'Check', 'Order', 'Outboard', 'Verdict', 'Emission',
                                   'Packet', 'Capped', 'Promote', 'LinuxRead', 'LinuxEof',
                                   'Hex', 'Writes', 'Stdout', 'Layout', 'Printer', 'Schedule', 'Join',
                                   'Compare', 'Parent', 'Walk/Hash', 'Platform', 'Key', 'Modes',
                                   'Publication', 'Initialize',
                                   'Manifest/Scan', 'Manifest/Step', 'Manifest/Record', 'Parse/Boundary',
                                   'Parse/Response', 'Parse/Construct', 'Parse/Step', 'Decode/Advance',
                                   'Decode/Lead', 'Decode/Short', 'Decode/Hex', 'Decode/Unicode'})
        self.assertEqual(profiles, {'dev', 'release'})
        self.assertEqual(len(names), 126)

    def test_profile_drift_preserves_operands(self):
        dev = ('let i ← n + 1#usize\n' * 30 + 'let len1 ← len - i2\n'
               + 'let i2 ← i1 + val\nlet i4 ← i3 + val\nlet i3 ← i2 - filled\n'
               + 'let filled1 ← filled + n\n' * 3)
        rel = ('let i ← lift (Std.Usize.wrapping_add n 1#usize)\n' * 30
               + 'let len1 ← lift (Std.U64.wrapping_sub len i2)\n'
               + 'let i2 ← lift (Std.U64.wrapping_add i1 val)\nlet i4 ← lift (Std.U64.wrapping_add i3 val)\n'
               + 'let i3 ← lift (Std.Usize.wrapping_sub i2 filled)\n'
               + 'let filled1 ← lift (Std.Usize.wrapping_add filled n)\n' * 3)
        dev += ('let written1 ← written + n1\nlet i1 ← b >>> 4#i32\nlet i4 ← 2#usize * i\n'
                '    let i8 ← i4 + 1#usize\n    let s ← Slice.update dst1 i8 i7\n')
        rel += ('let written1 ← lift (Std.Usize.wrapping_add written n1)\n'
                'let i1 ← lift (Std.U8.wrapping_shr b (IScalar.hcast .U32 4#i32))\n'
                'let i4 ← lift (Std.Usize.wrapping_mul 2#usize i)\n'
                '    let i8 ← lift (Std.Usize.wrapping_mul 2#usize i)\n'
                '    let i9 ← lift (Std.Usize.wrapping_add i8 1#usize)\n'
                '    let s ← Slice.update dst1 i9 i7\n')
        mac, linux = 'aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / 'dev', Path(d) / 'release'
            for folder, text in ((a, dev), (b, rel)):
                dst = folder / 'gen/B3sum'
                dst.mkdir(parents=True)
                (dst / 'Types.lean').write_text('same')
                (dst / 'Funs.lean').write_text(text)
            delta = check.check_profile_delta(a, b, mac)
            self.assertEqual(delta['release_wrapping_ops'], 42)
            with self.assertRaises(AssertionError):
                check.check_profile_delta(a, b, linux)
            for old, new in [('wrapping_add', 'wrapping_sub'), (' n ', ' k '),
                             ('1#usize', '2#usize'), ('U64.', 'Usize.'), ('i2', 'i1'), ('lift', 'massert')]:
                with self.subTest(old=old), self.assertRaises(AssertionError):
                    (b / 'gen/B3sum/Funs.lean').write_text(rel.replace(old, new, 1))
                    check.check_profile_delta(a, b, mac)
            probe = 'let at1 ← lift (Std.Usize.wrapping_add «at» i)\n' * 2
            (a / 'gen/B3sum/Funs.lean').write_text(dev + 'let at1 ← «at» + i\n' * 2)
            (b / 'gen/B3sum/Funs.lean').write_text(rel + probe)
            self.assertEqual(check.check_profile_delta(a, b, linux)['release_wrapping_ops'], 44)
            for old, new in [('4#i32', '3#i32'), ('U32', 'U64'), ('wrapping_shr', 'wrapping_shl'),
                             ('written n1', 'written n'), ('dst1 i9', 'dst1 i8'),
                             ('Usize.wrapping_mul 2#usize i', 'U64.wrapping_mul 2#usize i'), ('«at»', 'at'), ('Usize.wrapping_add «at»', 'U64.wrapping_add «at»'),
                             ('filled n', 'i n'), ('U64.wrapping_add i3', 'Usize.wrapping_add i3')]:
                (b / 'gen/B3sum/Funs.lean').write_text((rel + probe).replace(old, new, 1))
                with self.assertRaises(AssertionError):
                    check.check_profile_delta(a, b, linux)

    def test_llbc_identity(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d)
            doc = src / 'out.llbc'
            (src / 'src').mkdir()
            files = []
            for f in ('main', 'file_end', 'output', 'check', 'args', 'outboard', 'win_glob'):
                name = f'src/{f}.rs'
                (src / name).write_text(f)
                files.append(dict(name={'Local': name}, contents=f, crate_name='b3sum'))
            arch = 'x86_64-unknown-linux-gnu'
            cfg = dict(arch='X86_64', target_pointer_size=8, is_little_endian=True, panic_strategy='Abort')
            target = {'key': arch, 'value': cfg}
            checked = dict(ub_checks=False, overflow_checks=False, contract_checks=False)
            body = dict(crate_name='b3sum', preset='Aeneas', files=files,
                        target_information=[target], runtime_checks=checked)
            doc.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False, translated=body)))
            check.check_llbc(doc, arch, 'release', src)
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, arch, 'dev', src)
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, 'aarch64-apple-darwin', 'release', src)
            for bad in [dict(panic_strategy='Unwind'), dict(arch='AArch64'), dict(target_pointer_size=4),
                        dict(is_little_endian=False)]:
                target['value'] = cfg | bad
                doc.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False, translated=body)))
                with self.assertRaises(AssertionError):
                    check.check_llbc(doc, arch, 'release', src)
            target['value'] = cfg
            doc.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False, translated=body)))
            (src / 'src/check.rs').write_text('changed')
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, arch, 'release', src)

    def test_binder_is_reversible_and_retains_shift_operand(self):
        raw = ('namespace b3sum_api\ndef output.for_each_output_block_loop (output : Unit) :=\n'
               '      output.for_each_output_block_loop.body output\n  output.for_each_output_block_loop output\n'
               '| args.OutputFormat.Raw\n| args.OutputFormat.Text x\n'
               'core.ops.function.FnOnce T0 output.OutBuf\n'
               'core.ops.function.FnOnce output.print_hash_output.closure output.OutBuf\n'
               'let i ← lift (Std.U8.wrapping_shr b 4#i32)\n'
               + 'coreopsfunctionFnOnceT0TupleMut0OutBufResultTupleErrorInst.call_once\n' * 5)
        text = check.bind_funs(raw)
        self.assertEqual(text.count('BorrowOnce '), 2)
        self.assertEqual(text.count('| b3sum_api.args.OutputFormat.'), 2)
        self.assertIn('Std.U8.wrapping_shr b (IScalar.hcast .U32 4#i32)', text)
        self.assertIn('hcast .U32 3#i32', check.bind_funs(raw.replace('4#i32', '3#i32')))
        self.assertEqual(text.count('b3sum_api.output.'), 2)
        self.assertIn('def output.for_each_output_block_loop (output : Unit)', text)
        for bad in (raw + '  output.for_each_output_block_loop output\n', raw.replace('      output.', '   output.'),
                    raw.replace('4#i32', '4#u8'), raw.replace('T0 output.', 'T1 output.'), raw + 'BorrowOnce ',
                    raw.replace('| args.', '| other.', 1), raw.replace('Inst.call_once', 'Inst.other', 1),
                    raw.replace('def output.', 'def b3sum_api.output.'), raw + raw):
            with self.assertRaises(AssertionError):
                check.bind_funs(bad)

    def test_output_uses_and_writebacks(self):
        raw = ('output.write_all_stdout.closure.Insts.CoreOpsFunctionFnMutTupleShared1SliceU8ResultUsizeError.call_mut '
               'let p ← core.slice.Slice.as_ptr tupled_args\n'
               'let p1 ← core.ptr.const_ptr.RawPtrConstT.cast core.ffi.c_void p\n'
               'let i := Slice.len tupled_args\nlet rc ← libc.unix.write 2#i32 p1 i\n'
               'def end\nalloc.io.error.Error.new kind msg\nalloc.io.error.Error.new kind msg\n'
               'std.path.Path.to_string_lossy path\n'
               '(tupled_args : output.OutBuf) : Result ((core.result.Result Unit err.Error) × output.OutBuf)\n'
               + 'let (r, out1) ← coreopsfunctionFnOnceT0TupleMut0OutBufResultTupleErrorInst.call_once '
                 'write_digest out\n' * 5)
        # Operands like descriptor 2 must survive to the Lean fault control.
        check.output_shapes(raw)
        for old, new in [('p1 i', 'p i'), ('let i :=', 'let escaped := p1\nlet i :='),
                         ('rc ←', 'rc ← libc.unix.write '), ('out1)', '_)'), (' × output.OutBuf', ''),
                         ('Error.new kind', 'Error.other kind'), ('def end', 'axiom end')]:
            with self.subTest(old=old), self.assertRaises(AssertionError):
                check.output_shapes(raw.replace(old, new, 1))

    def test_opaque_output_regression(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp)
            functions = [dict(lean_name=root.replace('crate::', 'b3sum_api.').replace('::', '.'),
                              is_local=True, is_opaque=False, lean_file='Funs.lean', source=dict(file='src/output.rs'))
                         for root in check.OUTPUT_ROOTS]
            functions.append(dict(functions[0], lean_name='output.escape_terminal_text', is_opaque=True,
                                  lean_file='FunsExternal_Template.lean'))
            def verify():
                (raw / 'translation.json').write_text(json.dumps(dict(functions=functions, crate='b3sum',
                    charon_version=check.CHARON, aeneas_version=check.AENEAS)))
                check.output_sources(raw)
            verify()
            functions[0]['is_opaque'] = True
            with self.assertRaises(AssertionError):
                verify()
            functions.pop(0)
            with self.assertRaises(AssertionError):
                verify()
            for f in ('FunsExternal_Template.lean', 'TypesExternal_Template.lean'):
                (raw / f).write_text('axiom added : False')
            with self.assertRaisesRegex(AssertionError, 'review'):
                check.external_templates(raw, 'x86_64-unknown-linux-gnu')

    def test_delimiter_preserves_literal_and_requires_exact_width(self):
        def attempt(n, value, ty=2, copies=2):
            def stmt():
                rep = dict(value=value, count=lower.uint('Usize', n), value_is_sized=None)
                literal = dict(Untagged=dict(kind=dict(Repeat=rep), ty=dict(Untagged=lower.array(ty))))
                return dict(Assign=[dict(ty=literal['Untagged']['ty']), dict(Use=[dict(Const=literal), 'No'])])
            body = [stmt() for _ in range(copies)]
            with patch.object(lower, 'local', return_value=dict(body=body)):
                result = lower.delimiter({}, lambda d, k, v: d.__setitem__(k, v))
            for item in body:
                self.assertEqual(item['Assign'][1], dict(Aggregate=[lower.array(2), [dict(Const=value)] * 2]))
            return result
        for byte in (32, 42, 255):
            self.assertEqual(attempt(2, lower.uint('U8', byte)), [byte, byte])
        for count, value, ty, copies in [(1, lower.uint('U8', 32), 2, 2), (2, lower.uint('U8', 256), 2, 2),
                                          (2, lower.uint('U16', 32), 2, 2), (2, lower.uint('U8', 32), 3, 2),
                                          (2, lower.uint('U8', 32), 2, 1)]:
            with self.assertRaises(AssertionError):
                attempt(count, value, ty, copies)

    def test_lookup_rejects_escaping_and_identity_observing_loans(self):
        u8 = lower.uint('U8', 0)['Untagged']['ty']
        usize = lower.uint('Usize', 0)['Untagged']['ty']
        arr = dict(Untagged=lower.array(16))
        def slot(i, ty):
            return dict(kind=dict(Local=i), ty=dict(Untagged=dict(Ref=['Erased', ty, 'Shared'])))
        ref, tmp, alias = slot(1, arr), slot(2, arr), slot(3, u8)
        view = dict(kind=dict(Projection=[ref, 'Deref']), ty=arr)
        fetch = dict(kind=dict(Projection=[alias, 'Deref']), ty=u8)
        val = dict(kind=dict(Local=4), ty=u8)
        generics = dict(types=[u8, usize, u8], const_generics=[lower.uint('Usize', 16)])
        call = dict(func=dict(Regular=dict(kind=dict(Fun=0), generics=generics)),
                    args=[dict(Move=tmp), dict(Copy=[dict(ty=usize), {}])])
        body = [dict(kind=k) for k in [dict(Assign=[ref, {}]), dict(Borrowck=dict(FakeRead=view)),
                dict(Assign=[tmp, dict(Ref=dict(kind='Shared', place=view))]), dict(Call=dict(call=call, dest=alias)),
                dict(Assign=[val, dict(Use=[dict(Copy=[fetch, {}]), 'Yes'])])]]
        def check_uses(extra=None):
            crate = dict(fun_decls=[dict(item_meta=dict(is_local=False))])
            lower.only_index(crate, [body, extra], body, ref, 0, len(body))
        with patch.object(lower, 'name', return_value='core::array::Impl::index'):
            check_uses()
            for loan in (ref, tmp, alias):
                with self.assertRaises(AssertionError):
                    check_uses(dict(Escape=loan))
            fetch['kind']['Projection'][1] = 'AddressOf'
            with self.assertRaises(AssertionError):
                check_uses()
            fetch['kind']['Projection'][1] = 'Deref'
            generics['const_generics'] = [lower.uint('Usize', 15)]
            with self.assertRaises(AssertionError):
                check_uses()

    @staticmethod
    def libc_crate(ordinal, linux=True):
        crate = dict(crate_name='b3sum', preset='Aeneas', files=[], item_names=[], fun_decls=[], global_decls=[])
        paths = ['write', 'linux_like::linux_l4re_shared::ESPIPE' if linux else 'bsd::apple::ESPIPE']
        if linux:
            paths.append('linux_like::linux::RWF_NOWAIT')
        for i, path in enumerate(paths):
            tree = None
            for part in ('libc', 'unix', *path.split('::')):
                tree = dict(Untagged=dict(parent=tree, elem=dict(Ident=[part, ordinal if part == 'libc' else 0])))
            src = '/cargo/registry/src/index/libc-0.2.191/src/unix/mod.rs'
            crate['files'].append(dict(name=dict(Local=src), crate_name='libc'))
            meta = dict(name=tree, is_local=False, span=dict(Untagged=dict(data=dict(file_id=i))))
            for kind, section in [('Fun', 'fun_decls'), ('Global', 'global_decls')]:
                if kind == 'Global' and path == 'write':
                    continue
                index = len(crate[section])
                crate['item_names'].append(dict(key={kind: index}, value=tree))
                crate[section].append(dict(item_meta=meta, def_id=index, operand=[1, 0, 'libc#1']))
        return json.loads(json.dumps(crate))  # no shared paths in Charon's non-deduplicated AST

    def test_numbered_libc_matches_unnumbered_without_editing_operands(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(lower, 'delimiter', return_value=[]), \
                patch.object(lower, 'inline_hex', return_value=[]), patch.object(lower, 'error_boundary', return_value=[]):
            raw = Path(temp) / 'in.llbc'
            for linux in (False, True):
                for ordinal in (1, 0):
                    dest = Path(temp) / f'{linux}-{ordinal}.llbc'
                    raw.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False,
                                                   translated=self.libc_crate(ordinal, linux))))
                    report = lower.adapt(raw, dest)
                    self.assertEqual(json.loads(dest.read_bytes())['translated'], self.libc_crate(0, linux))
                    self.assertEqual(report['libc_ordinal'], ordinal)

    def test_libc_rejects_collisions_and_other_origins(self):
        for fault in ('mixed', 'split', 'foreign', 'extra', 'local', 'version', 'ordinal'):
            crate = self.libc_crate(2 if fault == 'ordinal' else 1)
            if fault == 'mixed':
                for key in ('item_names', 'fun_decls'):
                    crate[key][0] = self.libc_crate(0)[key][0]
            elif fault == 'split':
                crate['item_names'][0] = self.libc_crate(0)['item_names'][0]
            elif fault == 'foreign':
                crate['files'][1]['name']['Local'] = '/other/libc-0.2.191/src/unix/mod.rs'
            elif fault == 'extra':
                crate['other'] = {'Ident': ['libc', 0]}
            elif fault == 'local':
                crate['fun_decls'][0]['item_meta']['is_local'] = True
            elif fault == 'version':
                for f in crate['files']:
                    f['name']['Local'] = '/cargo/libc-0.2.192/src/unix/mod.rs'
            edits = []
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                lower.libc_ordinal(crate, lambda *edit: edits.append(edit))
            self.assertFalse(edits)

    def test_llbc_adaptation_requires_accounting_and_fresh_destination(self):
        def changed(crate, change):
            change(crate, 'field', 2)
            return []
        def unaccounted(crate, _):
            crate['hidden'] = True
        with tempfile.TemporaryDirectory() as temp, patch.object(lower, 'delimiter', changed), \
                patch.object(lower, 'inline_hex', return_value=[]), patch.object(lower, 'error_boundary', return_value=[]):
            raw, dest = Path(temp) / 'in.llbc', Path(temp) / 'out.llbc'
            raw.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False,
                                           translated=dict(self.libc_crate(1), field=1))))
            receipt = lower.adapt(raw, dest)
            self.assertEqual(json.loads(dest.read_bytes())['translated']['field'], 2)
            self.assertEqual(receipt['raw_sha256'], sha256(raw.read_bytes()).hexdigest())
            self.assertNotEqual(receipt['raw_sha256'], receipt['adapted_sha256'])
            with self.assertRaises(FileExistsError):
                lower.adapt(raw, dest)
            with patch.object(lower, 'inline_hex', unaccounted), self.assertRaisesRegex(AssertionError, 'unaccounted'):
                lower.adapt(raw, dest.with_suffix('.bad'))

    def test_dependency_paths_cannot_be_unrelated_or_proof_only(self):
        names = {0: '', 1: 'proof', 2: 'function', 3: 'other'}
        declarations = {'entry': 'def', 'proof': 'thm', 'function': 'def', 'other': 'def'}
        bodies = {'entry': (0, -1), 'proof': (1, -1)}
        edges = [-3, -1, -1, -4, -1, -1]
        graph = names, declarations, bodies, edges
        targets = {'entry': ('function',)}
        self.assertEqual(certificate.require_paths(*graph, targets), 1)
        with self.assertRaisesRegex(AssertionError, 'missing'):
            certificate.require_paths(*graph, {'entry': ('other',)})
        with self.assertRaisesRegex(AssertionError, 'missing'):
            certificate.require_paths(*graph, targets, execution=True)
        edges[0] = -4
        self.assertEqual(certificate.require_paths(*graph, targets, execution=True), 1)
        self.assertEqual(certificate.CHECKERS, ('leanchecker', 'leanchecker-paranoid'))
        reports = "'ok' does not depend on any axioms\n"
        with self.assertRaisesRegex(AssertionError, 'duplicate'):
            check.check_axioms(reports * 2, ('ok',))

    def test_linked_path_rejects_spec_fallbacks_even_after_finding_target(self):
        root = 'B3sumVerify.Locked.fixture'
        names = {0: '', 1: root, 2: 'implementation', 3: 'Blake3.hash'}
        declaration = {root: 'def', 'implementation': 'def'}
        graph = names, declaration, {root: (0, -1)}, [-5, -4, -1]
        edges = {root: ('implementation',)}
        self.assertEqual(certificate.require_paths(*graph, edges), 1)
        with self.assertRaises(AssertionError):
            certificate.require_paths(*graph, edges, execution=True)
        for bad in ('B3sumVerify.Blake3Contract', 'B3sumVerify.HostContract'):
            names[3] = bad
            with self.assertRaises(AssertionError):
                certificate.require_paths(*graph, edges)

    def test_parser_cannot_execute_its_own_answer(self):
        p = certificate.PARSE
        names = {0: '', 1: p, 2: 'body', 3: 'ok'}
        graph = names, {p: 'def', 'body': 'def'}, {p: (0, -1)}, [-5, -4, -1]
        paths = {p: ('body',)}
        self.assertEqual(certificate.require_paths(*graph, paths, execution=True), 1)
        for forbidden in ('B3sumVerify.Parse.fields', 'B3sumVerify.encodeHex', 'b3sum_api.check.hex_half_byte',
                          'ParseFlow.factored', 'Blake3.hash', 'manifest_api.encoded'):
            names[3] = forbidden
            with self.subTest(forbidden=forbidden), self.assertRaises(AssertionError):
                certificate.require_paths(*graph, paths, execution=True)

    def test_decoder_and_comparison_must_not_execute_the_specification(self):
        # The forbidden branch is reached *after* the required call. A
        # proof may use the grammar but cannot supply an execution edge.
        dec = 'decode_api.check.unescape'
        ns = 'B3sumVerify.Escape.'
        for root in (dec, ns + 'linked', ns + 'Compared'):
            names = {0: '', 1: root, 2: 'decode_api.check.unescape_loop0', 3: 'parse_api.splitFirst'}
            decl = {root: 'def', names[2]: 'def'}
            paths = {root: (names[2],)}
            graph = names, decl, {root: (0, -1)}, [-5, -4, -1]
            self.assertEqual(certificate.require_paths(*graph, paths, execution=True), 1)
            decl[names[2]] = 'thm'
            with self.assertRaisesRegex(AssertionError, 'missing'):
                certificate.require_paths(*graph, paths, execution=True)
            decl[names[2]] = 'def'
            for forbidden in ('Reads', 'Record', 'Token', 'Name', 'number', 'spelling', 'render', 'packet'):
                names[3] = ns + forbidden
                self.assertEqual(certificate.require_paths(*graph, paths), 1)
                with self.subTest(root=root, symbol=names[3]), self.assertRaises(AssertionError):
                    certificate.require_paths(*graph, paths, execution=True)
            for forbidden in ('B3sumVerify.Line.frame', 'B3sumVerify.Parse.names', 'B3sumVerify.encodeHex',
                              'B3sumVerify.Layout.record', 'DecodeFlow.original', 'Blake3.blake3', 'Serial.reference'):
                names[3] = forbidden
                with self.subTest(root=root, symbol=names[3]), self.assertRaises(AssertionError):
                    certificate.require_paths(*graph, paths, execution=True)

    def test_single_entry_check_must_not_consult_the_manifest_oracle(self):
        p = 'B3sumVerify.Parse.Passed'
        names = {0: '', 1: p, 2: 'body', 3: 'B3sumVerify.Line.standard'}
        graph = names, {p: 'def', 'body': 'def'}, {p: (0, -1)}, [-5, -4, -1]
        paths = {p: ('body',)}
        self.assertEqual(certificate.require_paths(*graph, paths, execution=True), 1)
        for bad in ('B3sumVerify.Parse.Form', 'B3sumVerify.Parse.fields', 'B3sumVerify.Parse.hexText',
                    'B3sumVerify.Line.frame', 'B3sumVerify.Line.chunks', 'B3sumVerify.encodeHex',
                    'B3sumVerify.c2spDigest', 'ParseFlow.original', 'LineFlow.factored'):
            names[3] = bad
            with self.subTest(forbidden=bad), self.assertRaises(AssertionError):
                certificate.require_paths(*graph, paths, execution=True)

    def test_reader_writeback_shapes(self):
        raw = ('read := Mut0R.Insts.AllocIoReadRead.read readReadInst\n'
               'let (r, hasher2, file1) ← update_from_counted (Mut0R.Insts.AllocIoReadRead\n'
               '  std.fs.File.Insts.AllocIoReadRead) hasher1 file\n'
               'let (r, hasher2, _) ← update_from_counted (Mut0R.Insts.AllocIoReadRead\n'
               '  file_end.PreadReader.Insts.AllocIoReadRead) hasher1 reader\n')
        check.check_readers(raw)
        for bad in (raw + raw, raw.replace(', file1', ''), raw.replace('PreadReader', 'Other'),
                    raw.replace('readReadInst', 'other'), raw.replace('hasher1 file', 'hasher1 reader')):
            with self.assertRaises(AssertionError):
                check.check_readers(bad)

    def test_controls_need_a_proof_failure_not_a_failed_run(self):
        err = 'Verdict.lean:60:20: error: Type mismatch'
        lint = 'Verdict.lean:22:11: error: This simp argument is unused:'
        def evidence(text, rc=1, module='Verdict'):
            return controls.proof_error(check.LeanFailure(module, rc, text), 'Verdict')
        self.assertEqual(evidence(lint + '\n' + err), err)
        self.assertTrue(evidence('/home/timeout-project/' + err))
        self.assertTrue(evidence(err + '\n  core.io.error.ErrorKind.Interrupted'))
        for bad in ('error: unrelated', 'lean: error(compiler): unexpected', 'interrupted',
                    'Verdict.lean:8:1: error: unexpected token', 'Verdict.lean:18:1: error(unknown): unsupported',
                    'maximum number of steps', 'excessive memory consumption', 'deep recursion'):
            self.assertIsNone(evidence(err + '\n' + bad))
            self.assertIsNone(evidence(bad + '\n' + err))
        for rc in (0, -9, 2, 124, 137):
            self.assertIsNone(evidence(err, rc))
        self.assertIsNone(evidence(err, module='B3sum/Funs'))
        for invalid in (lint, 'Other' + err, 'error: unsolved goals', 'Unknown identifier',
                        'Verdict.lean:8:5: error: `simp` made no progress'):
            self.assertIsNone(evidence(invalid))
        for bad in ('deterministic timeout', 'maximum recursion depth', 'maximum number of heartbeats',
                    'stack overflow', 'out of memory', 'unknown identifier', 'failed to synthesize',
                    'object file missing', 'A.lean:10:20: error: Type mismatch'):
            self.assertIsNone(evidence(err + '\n' + bad))
            self.assertIsNone(evidence(bad + '\n' + err))

    def test_input_controls_require_the_expected_goal(self):
        names = {name for name, _, _, _, m, _ in controls.cases_for('x86_64-unknown-linux-gnu')
                 if m in {'Packet', 'Capped', 'Promote', 'LinuxRead', 'LinuxEof'}}
        self.assertEqual(set(controls.INPUT_GOALS), names)
        line = 'Packet.lean:10:5: error: unsolved goals'
        for name, (a, b) in controls.INPUT_GOALS.items():
            with self.subTest(name=name):
                head = line + '\nh : ErrorKind.WouldBlock\n'
                controls.require_input_goal(name, line, head + f'⊢ {a} =\n  {b}')
                for bad in (f'⊢ {a}', f'{a}\n⊢ {b}', f'⊢ {b}\n{line}\n⊢ {a}', f'{a} = {b}'):
                    with self.assertRaises(AssertionError):
                        controls.require_input_goal(name, line, head + bad)
        with self.assertRaises(AssertionError):
            a, b = controls.INPUT_GOALS['packet_retry_wrong_error']
            controls.require_input_goal('packet_retry_wrong_error', line, line + f'\n⊢ {a} = {b}')

    def test_output_controls_need_the_actual_failed_goal(self):
        names = {case[0] for case in controls.OUTPUT_CONTROLS}
        self.assertEqual(set(controls.STRICT_GOALS), names | {
            'write_hash_text_truncate', 'update_skip_serial', 'outboard_finish_tree_drop_odd_last'})
        self.assertTrue(controls.STRICT_CONTEXT.keys() <= names)
        self.assertEqual(len(names), 22)
        for name, (x, y) in controls.STRICT_GOALS.items():
            with self.subTest(name=name):
                count = 2 if name in ('stdout_retry_other', 'path_skip_backslash') else 1
                line = 'Proof.lean:5:7: error: unsolved goals\n'
                context = 'hyp : ' + controls.STRICT_CONTEXT.get(name, '') + '\n'
                goal = f'⊢ {x} =\n  {y}\n'
                valid = (line + context + goal) * count
                controls.require_strict_goal(name, valid)
                for bad in ('', valid + line + '⊢ True\n', valid.replace(goal, f'⊢ {x}\ncase other\n⊢ {y}\n', 1),
                            valid.replace(goal, f'⊢ {x}\n⊢ {y}\n', 1), valid.replace(goal, f'h : {x}\n⊢ {y}\n', 1),
                            valid.replace(goal, f'⊢ {x}\nProof.lean:2:3: error: This simp argument is unused:\n{y}\n', 1)):
                    with self.assertRaises(AssertionError):
                        controls.require_strict_goal(name, bad)
                if name in controls.STRICT_CONTEXT:
                    with self.assertRaises(AssertionError):
                        controls.require_strict_goal(name, valid.replace(context, '', 1))

    def test_record_faults_require_all_equations_with_their_witnesses(self):
        self.assertEqual({x[0] for x in controls.LINE_CONTROLS}, set(controls.LINE_GOALS))
        self.assertEqual(sum(map(len, controls.LINE_GOALS.values())), 20)
        self.assertEqual({x[0] for x in controls.PARSE_CONTROLS}, set(controls.PARSE_GOALS))
        self.assertEqual(sum(map(len, controls.PARSE_GOALS.values())), 17)
        self.assertEqual({x[0] for x in controls.DECODE_CONTROLS}, set(controls.DECODE_GOALS))
        self.assertEqual(sum(map(len, controls.DECODE_GOALS.values())), 18)
        goals = controls.LINE_GOALS | controls.PARSE_GOALS | controls.DECODE_GOALS
        for name, _, _, _, target, _ in (*controls.LINE_CONTROLS, *controls.PARSE_CONTROLS, *controls.DECODE_CONTROLS):
            line = f'/{target}.lean:4:1: error: unsolved goals\n'
            examples = [line + f'{witness}\n⊢ {x} =\n  {y}\n' for x, y, witness in goals[name]]
            evidence = ''.join(examples)
            self.assertTrue(controls.proof_error(check.LeanFailure(target, 1, evidence), target))
            controls.require_line_goal(name, evidence)
            if name == 'parse_gnu':
                with self.assertRaises(AssertionError):
                    controls.require_line_goal(name, evidence.replace('"  "', '" "'))
            lint = f'/{target}.lean:4:5: error: This simp argument is unused:\n  hint\n'
            controls.require_line_goal(name, evidence + lint)
            with self.assertRaises(AssertionError):
                controls.require_line_goal(name, evidence + lint + '⊢ unrelated goal\n')
            if name in controls.DECODE_GOALS:
                # Both values in the same goal but on the wrong side,
                # or in an intermediate branch rather than the result.
                for drift in (' = stale', ' then stale'):
                    with self.assertRaises(AssertionError):
                        controls.require_line_goal(name, evidence.rstrip() + drift + '\n')
            for i, (left, right, ctx) in enumerate(goals[name]):
                for wrong in ['', line + f'{ctx}\n⊢ {right} = {left}', line + f'{ctx}\n⊢ {left}\n⊢ {right}',
                              line + f'{ctx}\n⊢ {left}\ncase other\n⊢ {right}', line + f'⊢ {left} = {right}',
                              line + f'{ctx}\n⊢ other{left} = {right}', line + f'{ctx}\n⊢ {left} = {right}o',
                              line + f'{ctx}\n⊢ {left} = {right}\n⊢ True']:
                    with self.subTest(name=name, index=i, wrong=wrong), self.assertRaises(AssertionError):
                        controls.require_line_goal(name, ''.join([*examples[:i], wrong + '\n', *examples[i+1:]]))

    def test_serial_controls_require_disputed_operands_in_one_goal(self):
        for target in ('aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'):
            cases = controls.serial_cases(target)
            goals = controls.serial_goals(target)
            self.assertEqual(set(goals), {c[0] for c in cases})
            self.assertEqual(len(cases), 23 if locked.arm(target) else 22)
            for name, (left, right) in goals.items():
                with self.subTest(target=target, name=name):
                    line = 'Proof.lean:5:7: error: unsolved goals\n'
                    ctx = 'hyp : ' + controls.SERIAL_CONTEXT.get(name, '') + '\n'
                    goal = f'⊢ {left} = {right}\n'
                    controls.require_serial_goal(name, target, line + ctx + goal)
                    for bad in (ctx + goal, line + ctx + f'⊢ {left}\ncase other\n⊢ {right}',
                                line + ctx + f'⊢ {left}\n{line}⊢ {right}',
                                line + ctx + goal + line + '⊢ True', line + f'hyp : {left}\n⊢ {right}'):
                        with self.assertRaises(AssertionError):
                            controls.require_serial_goal(name, target, bad)
                    if name in controls.SERIAL_CONTEXT:
                        with self.assertRaises(AssertionError):
                            controls.require_serial_goal(name, target, line + goal)

    def test_dynamic_error_is_exactly_the_opaque_box_witness(self):
        def named(*parts):
            value = None
            for part in parts:
                value = dict(Untagged=dict(parent=value, elem=dict(Ident=[part, 0])))
            return dict(item_meta=dict(name=value))
        names = [named('core', 'error', 'Error'), named('core', 'marker', 'Send'), named('core', 'marker', 'Sync')]
        crate = dict(type_decls=[named('alloc', 'boxed', 'Box')], trait_decls=names)
        clauses = [dict(trait_=dict(skip_binder=dict(id=i))) for i in range(3)]
        value = dict(Untagged=dict(TypeVar=dict(Bound=[0, 0])))
        binder = dict(params=dict(trait_clauses=clauses), skip_binder=value)
        dyn = dict(Untagged=dict(DynTrait=dict(binder=binder)))
        box = dict(builtin='Box', id=0, generics=dict(types=[dyn]))
        ty = dict(Untagged=dict(Adt=box))
        lower.dynamic_box(crate, ty)
        for other in ([], clauses[:-1], clauses * 2):
            with patch.dict(binder['params'], trait_clauses=other), self.assertRaises(AssertionError):
                lower.dynamic_box(crate, ty)
        with patch.dict(binder, skip_binder='unknown'), self.assertRaises(AssertionError):
            lower.dynamic_box(crate, ty)
        with patch.dict(box, builtin='Vec'), self.assertRaises(AssertionError):
            lower.dynamic_box(crate, ty)
        names[0] = named('other', 'error', 'Error')
        with self.assertRaises(AssertionError):
            lower.dynamic_box(crate, ty)

    def test_replay_both_or_fail(self):
        accepted = 'Lean default kernel accepts the solution\n'
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'LEANBIN': tmp}), \
                patch.object(certificate, 'inspect', return_value={}), \
                patch.object(certificate.subprocess, 'check_output', return_value=accepted) as check_output:
            root = Path(tmp)
            for tool in certificate.CHECKERS:
                (root / tool).write_text(tool)
            cert = root / 'proof.ndjson'
            cert.write_bytes(b'fixture')
            sha = sha256(cert.read_bytes()).hexdigest()
            result = certificate.replay(cert, sha, ['theorem'], ['definition'])
            self.assertEqual(tuple(result['checkers']), certificate.CHECKERS)
            self.assertEqual([call.args[0][4].name for call in check_output.call_args_list], list(certificate.CHECKERS))
            check_output.side_effect = [accepted, 'not accepted']
            with self.assertRaises(AssertionError):
                certificate.replay(cert, sha, ['theorem'], ['definition'])
            def changed(*args, **kwargs):
                cert.write_bytes(b'different')
                return accepted
            check_output.side_effect = changed
            with self.assertRaisesRegex(AssertionError, 'export changed'):
                certificate.replay(cert, sha, ['theorem'], ['definition'])

    def test_fail_closed_cli(self):
        for script in ('check.py', 'controls.py', 'run.py'):
            cmd = [sys.executable, '-I', '-B']
            p = subprocess.run(cmd + ['-O', VER / script, '--help'], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('assertions', p.stderr)
            args = ['--out-dir', ROOT] if script == 'run.py' else [ROOT]
            p = subprocess.run(cmd + [VER / script, *args], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('outside the repository', p.stderr)
        with tempfile.TemporaryDirectory() as temp:
            link = Path(temp) / 'link'
            link.symlink_to(VER, target_is_directory=True)
            with self.assertRaises(ValueError):
                run.outside_repo(link / 'bad')
            with self.assertRaises(FileExistsError):
                run.fresh_dir(Path(temp), 'fresh')
            self.assertTrue(link.is_symlink())

    def test_both_profiles_and_controls_in_one_command(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {
            'AEB': '/tools/backends/lean', 'LEANBIN': '/bin', 'CARGO_HOME': '/cargo',
        }), patch.object(run.subprocess, 'run') as spawn, patch('builtins.print'):
            payload = b'tested release'
            def stage(cmd, **kwargs):
                if str(VER / 'check.py') in cmd:
                    base = Path(cmd[cmd.index(str(VER / 'check.py')) + 1])
                    (base / 'release').mkdir(parents=True)
                    target = cmd[cmd.index('--target') + 1] if '--target' in cmd else 'host'
                    release = {'examples': {'host': 'host'}, 'cli_sha256': sha256(payload).hexdigest()}
                    (base / 'summary.json').write_text(json.dumps({'target': target, 'profiles': {'release': release}}))
                    (base / 'release' / 'tested-cli').write_bytes(payload)
                else:
                    base = Path(cmd[cmd.index('--baseline') + 1])
                    self.assertFalse((base.parent / 'b3sum').exists())
                    if base.parent.name == 'drift':
                        (base / 'release' / 'tested-cli').write_bytes(b'other build')
                    if base.parent.name == 'fail':
                        raise subprocess.CalledProcessError(1, cmd)
            spawn.side_effect = stage
            folder = Path(temp).resolve() / 'evidence'
            run.main(['--use-env-tools', '--jobs', '1', '--controls', '--target', 'fixture', '--out-dir', str(folder)])
            positive, negative = spawn.call_args_list
            for call, script in ((positive, 'check.py'), (negative, 'controls.py')):
                self.assertTrue(call.kwargs['check'])
                cmd = call.args[0]
                self.assertIn(str(VER / script), cmd)
                self.assertEqual(cmd[cmd.index('--target') + 1], 'fixture')
            cmd = negative.args[0]
            self.assertEqual(cmd[cmd.index('--jobs') + 1], '1')
            self.assertEqual(cmd[cmd.index('--baseline') + 1], str(folder / 'check'))
            self.assertNotIn('--discard', cmd)
            run.main(['--use-env-tools', '--controls', '--out-dir', str(folder.parent / 'compact'), '--compact'])
            self.assertIn('--discard', spawn.call_args_list[-1].args[0])
            self.assertFalse((folder / 'b3sum').exists(), 'cross-target run')
            self.assertEqual((folder.parent / 'compact' / 'b3sum').read_bytes(), payload)
            for name, error in [('drift', RuntimeError), ('fail', subprocess.CalledProcessError)]:
                output = folder.parent / name
                with self.assertRaises(error):
                    run.main(['--use-env-tools', '--controls', '--out-dir', str(output)])
                self.assertFalse((output / 'b3sum').exists())

    def test_compact_requires_controls_and_a_fresh_destination(self):
        for args in ([], ['--controls'], ['--out-dir', 'unused']):
            p = subprocess.run([sys.executable, '-IB', VER / 'run.py', '--compact', *args],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, 2)
            self.assertIn('--compact requires', p.stderr)

    def test_serial_scheduler_disposes_before_next_and_stops_on_failure(self):
        cases = controls.CONTROLS[:3]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            called = []
            def trial(case, target, work, *_):
                self.assertEqual(target, 'fixture')
                called.append(case[0])
                if len(called) == 2:
                    self.assertFalse((root / called[0]).exists())
                    self.assertEqual((root / (called[0] + '.log')).read_bytes(), b'rejected')
                    raise AssertionError('second failed')
                obj = work / case[0] / 'out' / case[5]
                obj.mkdir(parents=True)
                (obj / (case[4] + '.log')).write_bytes(b'rejected')
                return {'name': case[0], 'profile': case[5], 'rejected_in': case[4]}
            with patch.object(controls, 'cases_for', return_value=cases), patch.object(controls, 'run_control', trial):
                with self.assertRaisesRegex(AssertionError, 'second failed'):
                    controls.run_cases(root, 'fixture', {}, root, root, root, jobs=1, discard=True)
            self.assertEqual(called, [cases[0][0], cases[1][0]])

    def test_proof_env_strips_ambient_overrides(self):
        dirty = {
            'PATH': '/usr/bin',
            'RUSTFLAGS': '-C opt-level=0',
            'LEAN_PATH': '/bad',
            'CARGO_PROFILE_RELEASE_OPT_LEVEL': '0',
            'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS': '-g',
            'HOME': '/tmp/home',
        }
        cleaned = run.proof_env(dirty, Path('/aeneas'), Path('/lean/bin'), Path('/cargo'))
        for bad in ('RUSTFLAGS', 'LEAN_PATH', 'CARGO_PROFILE_RELEASE_OPT_LEVEL', 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS'):
            self.assertNotIn(bad, cleaned)
        self.assertEqual(cleaned['RUSTUP_TOOLCHAIN'], run.RUST_TOOLCHAIN)
        self.assertEqual(cleaned['HOME'], '/tmp/home')

    def test_short_roots_forbid_lower_and_batch_contracts(self):
        for root in ('B3sumVerify.Locked.short_digest', 'B3sumVerify.Escape.short_quiet',
                     'B3sumVerify.Escape.short_transfer'):
            self.assertIn(root, certificate.SHORT_ROOTS)
            names = {1: root, 2: 'Serial.Single', 3: 'Serial.Lower'}
            decls = {names[i]: 'thm' for i in names}
            edges = certificate.array('i', [-2 - 2, -1, -1, -2 - 3, -1, -1])
            ok_bodies = {names[1]: (0, -1), names[2]: (-1, -1), names[3]: (-1, -1)}
            policy = {names[1]: (names[2],)}
            self.assertEqual(certificate.require_paths(names, decls, ok_bodies, edges, policy), 1)
            for forbidden in ('Serial.Lower', 'Serial.Prefetch', 'Serial.Many',
                              'Serial.Compression', 'Serial.Acquires'):
                names[3] = forbidden
                decls = {names[i]: 'thm' for i in names}
                bad_bodies = {names[1]: (0, 1), names[2]: (-1, -1), names[3]: (-1, -1)}
                with self.subTest(root=root, forbidden=forbidden), self.assertRaises(AssertionError):
                    certificate.require_paths(names, decls, bad_bodies, edges, policy)


if __name__ == '__main__':
    unittest.main()
