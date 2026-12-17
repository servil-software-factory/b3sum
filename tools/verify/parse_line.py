"""Source, generated body and library-boundary checks for parse_check_line."""
from hashlib import sha256
import json
from pathlib import Path
import re

import certificate
import locked
import parse_lower as lower

ROOTS = ('crate::check::parse_check_line',)
CUTS = ('crate::check::unescape',)
FLOW = ('Manifest/Flow', 'Parse/FlowCheck')
API = ('B3sum/TypesExternal', 'Parse/TypesExternal', 'Parse/Types', 'Parse/FunsExternal', 'Parse/Funs')
PROOFS = tuple('Parse/' + s for s in (
    'Construct', 'Boundary', 'Guard', 'Response', 'Path', 'Nibbles', 'Step', 'Readback', 'Pairs', 'Fields',
    'Text', 'Segments', 'Grammar', 'Links'))
CLAIMS = ('ParseFlow.checked', *('B3sumVerify.Parse.' + s for s in (
    'output_length', 'constructed', 'invalid', 'bsd_split', 'bsd_order', 'gnu_split',
    'hazard', 'applied', 'searched', 'accepted_chars', 'characters', 'marked', 'finish', 'spelling', 'octet',
    'nibble', 'times16', 'combine', 'advance', 'one', 'write', 'walk', 'readback', 'paired', 'field', 'selected',
    'text', 'same', 'reserved', 'width', 'starts', 'separate', 'joined', 'segments', 'mark', 'recovered',
    'endings', 'delimited', 'grammar', 'framed', 'roundtrip', 'plain', 'unambiguous', 'display', 'returned', 'verdict',
    'quiet', 'short_quiet')))

DEFINITIONS = (
    'ParseFlow.original', 'ParseFlow.factored', certificate.PARSE, *certificate.PARSE_CALLS,
    'B3sumVerify.Parse.application', certificate.PASSED, 'B3sumVerify.Parse.ShortPassed',
    *('B3sumVerify.Parse.' + s for s in (
        'obscures', 'valid', 'printable', 'names', 'scan', 'Pending', 'put', 'fields', 'trim', 'accepts',
        'hexText', 'lead', 'columns', 'ending', 'wire', 'Form', 'readAs')),
)

TEMPLATES = {
    'FunsExternal_Template.lean': '6e5ab8b82b649bae64533a877ef6f3d98b2fa001cfec34f02696b2e9e19ca114',
    'TypesExternal_Template.lean': '85aa9b608d80bb03660f9b10e89ebc95dae6b1e9d7dd02409ea8a1011e92a057',
}


def characters(raw: str, code: str) -> str:
    """Recover one encoded argument and render four raw single-byte
    literals as code points. No global escape processing. Preserve the
    original bytes, including CR distinct from LF, on reverse application.
    """
    assert code in lower.CODES and 'Char.ofNat' not in raw
    text, undo = raw, []
    for op, x, ch in [('contains', 'utf8_path', '\0'), ('contains', 'utf8_path', code),
                      ('strip_suffix', 'line', '\n'), ('strip_suffix', 'line1', '\r'),
                      ('strip_prefix', 'line2', '\\')]:
        head = f'core.str.Str.{op} Char.Insts.CoreStrPatternPattern {x} '
        literal = "'" + ch + "'"
        assert raw.count(literal) == text.count(head + literal) == 1, head
        point = 0xfffd if ch == code else ord(ch)
        escaped = head + f'(Char.ofNat {point})'
        text = text.replace(head + literal, escaped)
        undo.append((escaped, head + literal))
    assert '\0' not in text and '\r' not in text
    restored = text
    for escaped, original in undo:
        assert restored.count(escaped) == 1
        restored = restored.replace(escaped, original)
    assert restored == raw
    return text


def bind(raw: str) -> str:
    """Qualify just the mutable iterator dictionary, zip and its next
    call. Leave the shared right-hand iterator in the Aeneas prelude.
    """
    start = 'namespace parse_api\n'
    extra = 'variable [d : Decoder]\n'
    assert raw.count(start) == 1 and extra not in raw and 'actual_api.' not in raw
    text = raw.replace(start, start + extra)
    for call in ('core.iter.traits.iterator.Iterator (core.slice.iter.IterMut',
                 'core.iter.traits.iterator.Iterator.zip.trait_default',
                 'core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next'):
        assert text.count(call) == 1
        text = text.replace(call, 'actual_api.' + call)
    assert text.replace('actual_api.', '').replace(extra, '') == raw
    return text


def methods(folder):
    data = json.loads((folder / 'translation.json').read_bytes())
    assert (data['crate'], data['charon_version'], data['aeneas_version']) == (
        'b3sum', '0.1.341', 'nightly-2026.12.12-b89ab1e')
    const, = data['globals']
    assert const['lean_name'] == 'blake3_servil_core.OUT_LEN'
    assert const['source']['file'].endswith('/' + locked.CORE + '-' + locked.VERSION + '/src/lib.rs')
    decoder, *transparent = [m for m in data['functions'] if m['is_local']]
    assert (decoder['rust_name'], decoder['lean_name'], decoder['is_opaque'], decoder['lean_file']) == (
        'b3sum::check::unescape', 'check.unescape', True, 'FunsExternal_Template.lean')
    assert decoder['source']['file'] == 'src/check.rs'
    symbols = [f['lean_name'] for f in transparent]
    assert tuple(symbols) == certificate.PARSE_BODIES
    for f in transparent:
        assert not f['is_opaque'] and f['lean_file'] == 'Funs.lean'
        path = f['rust_name']
        if path.startswith('b3sum::output::'):
            assert f['source']['file'] == 'src/output.rs'
            assert path == lower.HAZARD or path.startswith('b3sum::output::{impl core::ops::function::Fn')
        else:
            assert f['source']['file'] == 'src/check.rs'
            assert path.split('::{')[0] in (lower.PARSER, lower.INVALID, 'b3sum::check::hex_half_byte')
    return symbols


def match_library(w: Path, index: str):
    """Match the template constant and the From implementation to
    transparent definitions in the core extracted from the locked crate.
    """
    core = json.loads((w / 'Api/translation.json').read_bytes())
    parser = json.loads((w / 'Parse/raw/translation.json').read_bytes())
    origin = f'/cargo/registry/src/{index}/{locked.CORE}-{locked.VERSION}/'
    matched = []
    for table, symbol in [('globals', 'OUT_LEN'), ('functions', 'Hash.Insts.CoreConvertFromArrayU832.from')]:
        call, = [s for s in parser[table] if s['lean_name'] == 'blake3_servil_core.' + symbol]
        target, = [s for s in core[table] if s['lean_name'] == 'actual_api.' + symbol]
        assert call['lean_file'] == 'FunsExternal_Template.lean' and not call['is_local']
        assert target['lean_file'] == 'Funs.lean' and target['is_local']
        if table == 'functions':
            assert call['is_opaque'] and not target['is_opaque']
        assert call['rust_name'] == target['rust_name']
        assert call['source']['file'] == origin + target['source']['file'] == origin + 'src/lib.rs'
        assert call['source']['begin_line'] == target['source']['begin_line']
        matched.append(symbol)
    return matched


def read(folder: Path, code: str):
    raw = folder / 'raw'
    funs, types = [(raw / (stem + '.lean')).read_bytes().decode() for stem in ('Funs', 'Types')]
    # Known notices for two missing Iterator fields. Require the actual
    # dictionary applications and the concrete dependency paths at replay.
    expected = ['[Warn ] ' + locked.ZIP.replace("'zip'", repr(k)) for k in ('zip', 'any')]
    body = locked.complete((folder / 'aeneas.log').read_text(), funs + types, expected)
    assert body.count('core.iter.traits.iterator.Iterator.any.default') == 1
    assert body.count('core.iter.traits.iterator.IteratorChars') == 1
    assert body.count('check.unescape') == 1
    assert 'discriminant' not in funs.lower()
    # The generated instance would conflict with the application slice.
    # Only the instance attribute is removed, no cast or data declaration.
    before = '@[discriminant isize]\ninductive err.Error where'
    after = 'inductive err.Error where'
    assert types.count('discriminant') == types.count(before) == types.count(after) == 1
    clean = types.replace(before, after)
    assert clean.replace(after, before) == types
    return {'Types': clean, 'Funs': bind(characters(funs, code))}, {
        'methods': methods(raw), 'templates': locked.templates(raw, TEMPLATES),
        'translation': sha256((raw / 'translation.json').read_bytes()).hexdigest(),
        'raw': sha256(funs.encode()).hexdigest()}


def stage(w: Path, inputs: dict, flow: list, *, write: bool):
    assert inputs.keys() == {'src/main.rs', 'src/err.rs', 'src/output.rs', 'src/check.rs'}
    src, gen = w / 'Parse', w / 'gen/Parse'
    assert flow[0]['proof'] == flow[1]['proof'] == sha256((gen / 'FlowCheck.lean').read_bytes()).hexdigest()
    assert flow[0]['atoms'] == flow[1]['atoms'] and flow[0]['factored'] != flow[1]['factored']
    first, a = read(src, lower.CODES[0])
    second, b = read(src / 'alternate', lower.CODES[1])
    assert first == second and a['raw'] != b['raw'], 'literal leaked beyond the one str::contains argument'
    assert a['methods'] == b['methods'] and a['translation'] == b['translation']
    hashes = {}
    for key, text in first.items():
        path = gen / (key + '.lean')
        if write:
            with path.open('xb') as f:
                f.write(text.encode())
        assert path.read_bytes() == text.encode()
        hashes[key] = sha256(text.encode()).hexdigest()
    return dict(inputs=inputs, flow=flow, translations=[a, b], generated=hashes)


def check_record(w: Path, root: Path, receipt: dict, target: str, prof: str):
    src = w / 'Parse'
    source = src / 'parse.llbc'
    inputs = locked.source_inputs(source, root, target, prof, 'b3sum')
    records = []
    for folder, code in zip((src, src / 'alternate'), lower.CODES, strict=True):
        proof, record = lower.validate(source, folder / 'adapted/parse.llbc', code)
        assert (w / 'gen/Parse/FlowCheck.lean').read_bytes() == proof.encode()
        records.append(record)
    assert receipt == stage(w, inputs, records, write=False)


def arithmetic(dev: Path, release: Path, additional):
    """Two extractions of hex_half_byte share five wrapping operations.
    Compare, never rewrite proof inputs. Preserve literal whitespace.
    """
    assert (dev / 'Types.lean').read_bytes() == (release / 'Types.lean').read_bytes()
    checked, wrapped = [(folder / 'Funs.lean').read_bytes().decode() for folder in (dev, release)]
    sites = (('U8', 'sub', 'b', '48#u8', 1), ('U8', 'sub', 'b', '97#u8', 2),
             ('U8', 'add', 'i', '10#u8', 2), ('U8', 'mul', '16#u8', 'val', 1), *additional)
    assert 'wrapping_' not in checked and wrapped.count('wrapping_') == sum(row[-1] for row in sites)
    for width, op, x, y, count in sites:
        call = f'lift (Std.{width}.wrapping_{op} {x} {y})'
        assert wrapped.count(call) == count, call
        if op == 'shl':
            assert width == 'U32' and y == '(IScalar.hcast .U32 4#i32)'
            y = '4#i32'
        wrapped = wrapped.replace(call, f"{x} {dict(sub='-', add='+', mul='*', shl='<<<')[op]} {y}")
    # The extra line break in `hex_half_byte`.
    wrapped = wrapped.replace('then\n      let i ← b - 48#u8\n      ok', 'then let i ← b - 48#u8\n         ok')
    return checked, wrapped


def profile_delta(dev: Path, release: Path):
    checked, wrapped = arithmetic(dev, release, (
        ('U8', 'add', 'i1', 'val1', 1), ('Usize', 'mul', '2#usize', 'i1', 1)))
    assert checked == wrapped, 'review parser profile differences'
    return {'release_wraps': 8}
