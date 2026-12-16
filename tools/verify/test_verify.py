"""Completeness and pinning unit tests for b3sum's Lean 4 verification suite."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

VER = Path(__file__).resolve().parent
ROOT = VER.parents[1]
sys.path.insert(0, str(VER))
import certificate
import check
import controls
import examples
import output_lower as lower
import run


class TestB3sumVerify(unittest.TestCase):
    def test_spec_hash_pinned(self):
        spec = VER / 'spec' / 'Blake3.lean'
        self.assertTrue(spec.is_file())
        self.assertEqual(sha256(spec.read_bytes()).hexdigest(), check.SPEC_SHA256)

    def test_cli_matrix_rejects_drift_and_wrong_bytes(self):
        self.assertEqual({p.name for p in (VER / 'fixtures').glob('*.lean')}, {'Compare.lean'})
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

    def test_runner_matches_checker_pins(self):
        self.assertEqual(run.RUST_COMMIT, check.RUST)
        self.assertEqual(run.LEAN_COMMIT, check.LEAN)
        self.assertEqual(run.AENEAS_TAG, check.AENEAS)

    def test_claims_match_claims_lean(self):
        text = (VER / 'Claims.lean').read_text()
        printed = re.findall(r'^#print axioms (\S+)$', text, flags=re.M)
        self.assertEqual(tuple(printed), check.CLAIMS)
        self.assertEqual(len(set(check.CLAIMS)), len(check.CLAIMS))
        self.assertEqual(len(printed), 130)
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
            self.assertEqual(len(set(check.claims_for(linux))), 138)
            self.assertIn('B3sumVerify.Packet.exact_reads', check.claims_for(mac))
            self.assertIn('B3sumVerify.Cache.eof', check.claims_for(linux))
            self.assertNotIn('B3sumVerify.Cache.eof', check.claims_for(mac))
            self.assertEqual(len(set(check.defs_for(linux))), 95)
            self.assertEqual(len(set(check.defs_for(mac))), 90)
            self.assertIn('b3sum_api.file_end.cached_then_plain_loop.body', check.defs_for(linux))
            self.assertIn('b3sum_api.fill_loop.body', check.defs_for(mac))
            self.assertIn('b3sum_api.file_end.finish_positioned_hash', check.defs_for(mac))
        self.assertEqual(len(check.DEFINITIONS), len(set(check.DEFINITIONS)))
        self.assertIn('b3sum_api.output.for_each_output_block_loop.body', check.DEFINITIONS)
        self.assertIn('Blake3.output', check.DEFINITIONS)

    def test_complete_proof_dag(self):
        files = {p.stem: p for p in VER.glob('*.lean')}
        self.assertCountEqual(files.keys(), ['Checked', *check.MODULES, *check.LINUX_MODULES])
        for extra in ((), check.LINUX_MODULES):
            ordered = ['Checked', *check.MODULES, *extra]
            reached = {ordered[-1]}
            for m in reversed(ordered):
                self.assertIn(m, reached, f'orphan Lean module: {m}')
                for dep in re.findall(r'^(?:public )?import ([\w.]+)', files[m].read_text(), re.M):
                    if dep not in ('Aeneas', 'B3sum.Funs', 'Blake3'):
                        self.assertLess(ordered.index(dep), ordered.index(m))
                        reached.add(dep)

    def test_fault_dependencies_are_fresh_and_complete(self):
        mac, linux = 'aarch64-apple-darwin', 'x86_64-unknown-linux-gnu'
        self.assertEqual(check.proof_order(mac), check.MODULES)
        self.assertEqual(check.proof_order(linux), check.MODULES + check.LINUX_MODULES)
        with self.assertRaises(AssertionError):
            check.proof_order(mac, 'LinuxRead')
        self.assertEqual(check.proof_order(linux, 'LinuxEof'), ('Contract', 'Capped', 'LinuxRead', 'LinuxEof'))
        self.assertEqual(check.proof_order(mac, 'Packet'), ('Contract', 'Packet'))
        for target in (mac, linux):
            for _, _, _, _, mod, _ in controls.cases_for(target):
                order = check.proof_order(target, mod)
                self.assertEqual(order[-1], mod)
                ready = {'Aeneas', 'Blake3', 'Checked', 'B3sum.Funs'}
                for m in order:
                    imports = re.findall(r'^(?:public )?import ([\w.]+)', (VER / f'{m}.lean').read_text(), re.M)
                    self.assertTrue(set(imports) <= ready)
                    ready.add(m)

    def test_ci_and_docs_match_the_suite(self):
        ci = (ROOT / '.github/workflows/ci.yml').read_text().split('  verify_lean:', 1)[1]
        self.assertIn('python3 tools/verify/test_verify.py', ci)
        self.assertIn('python3 tools/verify/run.py --jobs 3 --controls', ci)
        target = 'x86_64-unknown-linux-gnu'
        self.assertIn(f'{len(controls.cases_for(target))} fault controls', ci)
        for file in (ROOT / 'README.md', VER / 'README.md', ROOT / 'QUALITY.md'):
            text = file.read_text()
            self.assertIn(f'{len(check.CLAIMS)} claims', text)
            self.assertIn(f'{len(controls.CONTROLS)} planted', text)
            self.assertIn(f'{len(check.claims_for(target))} claims', text)
            self.assertIn(f'{len(controls.cases_for(target))} planted', text)

    def test_no_sorry_or_axiom_in_proofs(self):
        for p in sorted(VER.rglob('*.lean')):
            if p.parent.name == 'spec':
                continue
            body = p.read_text()
            self.assertNotRegex(body, r'\b(?:sorry|sorryAx|admit|native_decide|run_cmd|Lean\.ofReduceBool)\b', str(p))
            self.assertNotRegex(body, r'(?m)^\s*(?:axiom|opaque|unsafe|#exit)\b|debug\.skipKernelTC', str(p))

    def test_controls_match_unique_source_lines(self):
        names = set()
        modules = set()
        profiles = set()
        self.assertEqual(len(controls.cases_for('aarch64-apple-darwin')), 64)
        for name, rel, old, new, mod, prof in controls.cases_for('x86_64-unknown-linux-gnu'):
            self.assertNotIn(name, names)
            names.add(name)
            self.assertIn(mod, check.MODULES + check.LINUX_MODULES)
            self.assertEqual(mod in check.LINUX_MODULES, name in {c[0] for c in controls.LINUX_CONTROLS})
            self.assertIn(prof, ('dev', 'release'))
            self.assertNotEqual(old, new)
            modules.add(mod)
            profiles.add(prof)
            src = (ROOT / rel).read_text()
            self.assertEqual(src.count(old), 1, f'{name} in {rel}')
        self.assertEqual(modules, {'Dispatch', 'Output', 'Check', 'Order', 'Outboard', 'Verdict', 'Emission',
                                   'Packet', 'Capped', 'Promote', 'LinuxRead', 'LinuxEof',
                                   'Hex', 'Writes', 'Stdout', 'Layout', 'Printer'})
        self.assertEqual(profiles, {'dev', 'release'})
        self.assertEqual(len(names), 68)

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
            target = {'key': 'verified', 'value': {'target_pointer_size': 8, 'is_little_endian': True}}
            checked = dict(ub_checks=False, overflow_checks=False, contract_checks=False)
            body = dict(crate_name='b3sum', preset='Aeneas', files=files,
                        target_information=[target], runtime_checks=checked)
            doc.write_text(json.dumps(dict(charon_version=check.CHARON, has_errors=False, translated=body)))
            check.check_llbc(doc, 'verified', 'release', src)
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, 'verified', 'dev', src)
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, 'other', 'release', src)
            (src / 'src/check.rs').write_text('changed')
            with self.assertRaises(AssertionError):
                check.check_llbc(doc, 'verified', 'release', src)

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
        for invalid in (lint, 'Other' + err, 'error: unsolved goals', 'Unknown identifier'):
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
            with patch.object(controls, 'CONTROLS', cases), patch.object(controls, 'run_control', trial):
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


if __name__ == '__main__':
    unittest.main()
