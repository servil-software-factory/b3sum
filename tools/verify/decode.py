"""Extract the callee of parse_check_line's one opaque unescape call.

Read raw bytes, not text-mode newlines. Keep the ASCII argument of each
push, the checked or wrapping shift with its actual count, and the error
shared across the two captures. No template declarations are imported.
"""
from hashlib import sha256
import json
from pathlib import Path

import certificate
import decode_lower as lower
import locked
import parse_line

ROOTS = parse_line.CUTS
FLOW = ('Decode/Flow', 'Decode/Plan')
API = ('Decode/TypesExternal', 'Decode/Types', 'Decode/FunsExternal', 'Decode/Funs')
PROOFS = tuple('Decode/' + s for s in (
    'Bytes', 'Lang', 'Advance', 'Digits', 'Lead', 'Short', 'Hex', 'Unicode', 'Token', 'Complete',
    'Link', 'Spelling', 'Output', 'Frame', 'Roundtrip'))
CLAIMS = ('DecodeFlow.lookup', 'DecodeFlow.checked', *certificate.escape(
    'append width rebuild utf8 front counted len before after hit miss separate encoded length noBrace unique digit '
    'shift shifted next advance accumulate value lead first final trailing nonempty short unknown octets bad hex '
    'digit_inj splitClose unicode token branch accepts progress start total success failure bounded spelled resolved '
    'entry label framed quiet short_quiet character inverse plainOutput clean recovers distinct recordName parseOutput '
    'countBytes boundary source issue recheck transfer short_transfer'))
DEFINITIONS = ('DecodeFlow.original', 'DecodeFlow.adapted',
    *(s for s in certificate.DECODE_CODE if s not in parse_line.DEFINITIONS),
    *certificate.escape('linked Compared ShortCompared Name Record number spelling render packet shownText cost marker text original'))

TEMPLATES = {
    'FunsExternal_Template.lean': 'acddaa3fada79b1ce012e8827551dc5aaac111072369fa4259132f6d2e749507',
    'TypesExternal_Template.lean': '1572052e86cd0ec1ea5d0326af488ae67d9c3155b9f3b792c80b6a37abb77b88',
}


def bind(raw: str, prof: str, shift: int) -> str:
    """Charon records the original arguments (lower.literals). Check the
    exact Aeneas sites too, before changing their spelling for Lean. CR
    and LF are *different* arguments. Keep the I32 operand of Rust's shl;
    the wrapping prelude operation requires a U32 count.
    """
    assert prof in ('dev', 'release') and type(shift) is int and 0 <= shift < 32
    assert 'Char.ofNat' not in raw and 'IScalar.hcast' not in raw
    sites = [('core.str.Str.find Char.Insts.CoreStrPatternPattern path ', '\\'), ('if c = ', '\\')]
    for index, (letter, value) in enumerate(zip('nrt\\', '\n\r\t\\', strict=True)):
        indent = ' ' * (6 + 2 * index)
        site = f"if c = '{letter}'\n{indent}then\n{indent}  let unescaped2 ← alloc.string.String.push unescaped1 "
        sites.append((site, value))
    # Bind the push on the backslash arm before its guard. Invert in
    # reverse order so every anchored occurrence can be checked again.
    assert raw.count("'\\'") == 3 and all(raw.count("'" + c + "'") == 1 for c in '\n\r\t')
    changes = [(key + "'" + ch + "'", key + f'(Char.ofNat {ord(ch)})') for key, ch in reversed(sites)]
    count = f'{shift}#i32'
    assert raw.count('#i32') == 1 and raw.count('wrapping_shl') == int(prof == 'release')
    if prof == 'release':
        call = 'let i ← lift (Std.U32.wrapping_shl cp '
        changes.append((call + count + ')', call + '(IScalar.hcast .U32 ' + count + '))'))
    else:
        assert raw.count('let i ← cp <<< ' + count + '\n') == 1
    text = raw
    for source, result in changes:
        assert text.count(source) == 1 and result not in text, source
        text = text.replace(source, result)
    assert "'\\'" not in text and "'\n'" not in text and not any(ord(c) < 32 and c != '\n' for c in text)
    restored = text
    for source, result in reversed(changes):
        assert restored.count(result) == 1
        restored = restored.replace(result, source)
    assert restored == raw
    return text


def types(raw: str, parser: str) -> str:
    """Use the parser's very same error carrier, including both arms."""
    error = ('inductive err.Error where\n| Io : core.io.error.Error → err.Error\n'
             '| Msg : String → err.Error\n\n')
    original = '@[discriminant isize]\n' + error
    alias = ('abbrev err.Error := parse_api.err.Error\nabbrev err.Error.Msg := parse_api.err.Error.Msg\n'
             'abbrev err.Error.Io := parse_api.err.Error.Io\n\n')
    assert raw.count('discriminant') == raw.count(original) == parser.count(error) == 1
    assert alias not in raw
    clean = raw.replace(original, alias)
    assert clean.replace(alias, original) == raw
    return clean


def methods(data, caller):
    assert (data['crate'], data['charon_version'], data['aeneas_version']) == (
        'b3sum', '0.1.341', 'nightly-2026.12.12-b89ab1e')
    assert data['globals'] == []
    functions = [m for m in data['functions'] if m['is_local']]
    names = [m['lean_name'] for m in functions]
    assert tuple(names) == certificate.DECODE_BODIES
    for f in functions:
        assert not f['is_opaque'] and f['lean_file'] == 'Funs.lean' and f['source']['file'] == 'src/check.rs'
    hex_byte, *closures, inner_step, inner, outer_step, outer, entry = functions
    for i, f in enumerate(reversed(closures)):
        marker = '{closure' + (f'#{i}' if i else '') + '}'
        assert f['rust_name'].startswith(lower.DECODER + '::{impl core::ops::function::FnOnce')
        assert lower.DECODER + '::' + marker in f['rust_name'] and f['rust_name'].endswith('::call_once')
    for i, f in enumerate((outer_step, outer, inner_step, inner)):
        assert f['def_id'] == entry['def_id'] and f['parent_lean_name'] == entry['lean_name']
        assert f['rust_name'] == entry['rust_name'] == lower.DECODER
        assert f['loop'] == dict(id=i//2, pos=[0] * (1 + i//2), is_body=i%2 == 0)
    for name, defn, opaque in [('check.unescape', entry, True), ('parse_api.check.hex_half_byte', hex_byte, False)]:
        call, = [m for m in caller['functions'] if m['lean_name'] == name]
        assert call['is_local'] and call['is_opaque'] == opaque
        assert call['lean_file'] == ('FunsExternal_Template.lean' if opaque else 'Funs.lean')
        assert call['rust_name'] == defn['rust_name'] and call['source'] == defn['source']
    return names


def stage(w: Path, inputs: dict, flow: dict, prof: str, *, write: bool):
    assert inputs.keys() == {'src/main.rs', 'src/check.rs', 'src/err.rs'}
    raw, gen = w / 'Decode/raw', w / 'gen/Decode'
    assert flow['proof'] == sha256((gen / 'Plan.lean').read_bytes()).hexdigest()
    translation = (raw / 'translation.json').read_bytes()
    names = methods(json.loads(translation), json.loads((w / 'Parse/raw/translation.json').read_bytes()))
    funs, decls = [(raw / (key + '.lean')).read_bytes().decode() for key in ('Funs', 'Types')]
    body = locked.complete((w / 'Decode/aeneas.log').read_text(), funs + decls)
    assert body.count('core.option.Option.ok_or_else') == body.count('core.result.Result.map_err') == 3
    assert body.count('core.str.iter.Chars.Insts.CoreIterTraitsIteratorIteratorChar.next') == 1
    assert 'discriminant' not in funs.lower()
    parser = (w / 'gen/Parse/Types.lean').read_bytes().decode()
    bound = {'Types': types(decls, parser), 'Funs': bind(funs, prof, flow['shift'])}
    hashes = {}
    for key, text in bound.items():
        path = gen / (key + '.lean')
        if write:
            with path.open('xb') as output:
                output.write(text.encode())
        assert path.read_bytes() == text.encode()
        hashes[key] = sha256(text.encode()).hexdigest()
    return dict(inputs=inputs, flow=flow, methods=names, templates=locked.templates(raw, TEMPLATES),
                translation=sha256(translation).hexdigest(), raw=sha256(funs.encode()).hexdigest(), generated=hashes)


def check_record(w: Path, root: Path, receipt: dict, target: str, prof: str):
    source = w / 'Decode/decode.llbc'
    inputs = locked.source_inputs(source, root, target, prof, 'b3sum')
    plan, record = lower.validate(source, w / 'Decode/adapted/decode.llbc')
    assert (w / 'gen/Decode/Plan.lean').read_bytes() == plan.encode()
    assert receipt == stage(w, inputs, record, prof, write=False)


def profile_delta(dev: Path, release: Path):
    checked, wrapped = parse_line.arithmetic(dev, release, (
        ('U32', 'shl', 'cp', '(IScalar.hcast .U32 4#i32)', 1), ('Usize', 'sub', 'i1', '1#usize', 1),
        ('Usize', 'add', 'i', '1#usize', 1), ('U8', 'add', 'i7', 'val1', 1), ('Usize', 'add', 'val1', '1#usize', 1)))
    split = 'let i5 ←\n' + ' ' * 30 + 'val1 + 1#usize'
    assert wrapped.count(split) == 1 and checked == wrapped.replace(split, 'let i5 ← val1 + 1#usize')
    return {'release_wraps': 11}
