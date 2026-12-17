"""Fresh proof inputs for b3sum's serial route through its Cargo.lock dependency."""
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import tomllib

import core_equality

VERSION = '0.20.0+5d7c17810c5c5d1cd4ccf6d8df2e6f29d504d822'
CORE = 'blake3-servil-core'
ARCHIVES = {
    'blake3-servil': '05aeba46462e3de2fe7ab167b5342794da5e7de13d4a99f48223a856892b9f0d',
    CORE: '7c228752fe5d5886ec5c7ac3b915c969931eb6e5cb340631e3348f8f281726dc',
    'blake3-servil-version': '925ffc479a6f7190cda725b45a2794895a695a5486fc216d61e6c6e897cbae16',
}
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
CORE_ROOTS = (
    'crate::convenience::hash', 'crate::convenience::hash_with', 'crate::throughput::context_key',
    'crate::Hash::as_bytes', '{impl core::cmp::PartialEq for crate::Hash}::eq',
    'crate::OUT_LEN', '{impl core::convert::From for crate::Hash}::from', 'crate::initialize',
)
CORE_CUTS = (
    'platform::_::drop', 'self_test::run_checks', 'self_test::_::drop',
    'tree::_::chunks', 'tree::_::parents', 'platform::_::compress_in_place', 'ct::eq_32',
)
ARM_CUTS = ('prefetch_cold', 'tree::_::children', 'tree::_::subtree', 'hash_one_chunk_root')
POOL_ROOTS = ('crate::use_pool_for',)
POOL_CUTS = ('actual_pool_threads', 'init_pool_inner')
ZIP = ("When retrieving the builtin information for trait decl 'core::iter::traits::iterator::Iterator', "
       "could not find the information for item 'zip'. The model defined in the Lean library seems to be "
       "missing the corresponding field.")


def arm(target: str) -> bool:
    assert target in ('aarch64-apple-darwin', 'aarch64-unknown-linux-gnu',
                      'x86_64-unknown-linux-gnu', 'x86_64-apple-darwin'), target
    return target.startswith('aarch64-')


def bind(raw: str, *, arm: bool, pool: bool, release: bool = False) -> str:
    """Supply only the service dictionary, qualify shadowed platform/domain
    namespaces and convert the single release PID shift count cast.
    Check exact byte-for-byte recovery, leaving each call and operand in place.
    """
    namespace = 'pool_api' if pool else 'actual_api'
    marker = f'namespace {namespace}\n'
    extra = 'variable [pool : Replies]\n' if pool else 'variable [m : Machine]\n'
    assert raw.count(marker) == 1 and extra not in raw and 'actual_api.' not in raw
    text = raw.replace(marker, marker + extra, 1)
    shift = 'Std.U64.wrapping_shl 1#u64 32#i32'
    cast = 'Std.U64.wrapping_shl 1#u64 (IScalar.hcast .U32 32#i32)'
    if not pool:
        assert cast not in raw
        detect = 'def platform.Platform.detect : Result platform.Platform := do\n'
        transmute = 'core.intrinsics.transmute platform.Platform code1'
        assert raw.count(detect) == 1 and raw.count('transmute') == 1 and raw.count(transmute) == 1
        assert transmute in raw.split(detect, 1)[1].split('\n\n', 1)[0]
        for name, count in [('platform.Sme2Turn.', 3 if arm else 2), ('domain.Domain.impl.', 2)]:
            assert text.count('← ' + name) == count, name
            text = text.replace('← ' + name, '← actual_api.' + name)
        record = 'let (platform, checked) ← self_test.run_checks\n  platform.Platform.record platform'
        assert text.count(record) == 1
        text = text.replace(record, record.replace('platform.Platform.', 'actual_api.platform.Platform.'))
        take = 'def platform.Sme2Turn.take\n  (platform : platform.Platform) (sme2_sized : Bool) :\n  Result '
        assert text.count(take) == 1
        before, _, rest = text.partition(take)
        body, sep, after = rest.partition('\n\n')
        assert body.startswith('platform.Sme2Turn') and body.count('platform.SME2_BUSY') == int(arm)
        text = before + take + body.replace('platform.', 'actual_api.platform.') + sep + after
        slow = 'def self_test.ensure_slow : Result Unit := do\n'
        assert text.count(slow) == 1
        assert text.count(shift) == text.count(slow + '  let i ← lift (' + shift + ')\n') == int(release)
        if release:
            text = text.replace(shift, cast, 1)
    recovered = text.replace(cast, shift).replace('actual_api.', '').replace(extra, '')
    assert recovered == raw
    return text


def lock(root: Path) -> None:
    manifest = tomllib.loads((root / 'Cargo.toml').read_text())
    assert manifest['dependencies']['blake3'] == {'package': 'blake3-servil', 'version': '=' + VERSION}
    assert all(manifest['profile'][p] == {'panic': 'abort'} for p in ('dev', 'release'))
    packages = tomllib.loads((root / 'Cargo.lock').read_text())['package']
    for name, pin in ARCHIVES.items():
        package, = [p for p in packages if p['name'] == name]
        assert (package['source'], package['version'], package['checksum']) == (REGISTRY, VERSION, pin), name
    by_name = {p['name']: p for p in packages}
    assert by_name['blake3-servil']['dependencies'] == [CORE]
    assert by_name[CORE]['dependencies'] == ['blake3-servil-version']
    assert 'blake3-servil' in by_name['b3sums']['dependencies']


def package(registry: Path, index: str, name: str) -> dict[str, bytes]:
    """Read regular files only, from the authenticated in-memory archive.
    Check Cargo's unpacked input too. Never write to the registry tree.
    """
    stem = name + '-' + VERSION
    raw = (registry / 'cache' / index / (stem + '.crate')).read_bytes()
    assert sha256(raw).hexdigest() == ARCHIVES[name], 'review archive: ' + stem
    unpacked = registry / 'src' / index / stem
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        for member in archive:
            parts = member.name.split('/')
            assert member.isfile() and parts[0] == stem and len(parts) > 1
            assert not {'', '.', '..'}.intersection(parts) and '\\' not in member.name
            rel = '/'.join(parts[1:])
            assert rel not in files, rel
            contents = archive.extractfile(member).read()
            assert (unpacked / rel).read_bytes() == contents, f'Cargo source differs: {stem}/{rel}'
            files[rel] = contents
    present = {p.relative_to(unpacked).as_posix() for p in unpacked.rglob('*') if p.is_file()}
    assert present - {'.cargo-ok'} == files.keys(), f'check contents of {stem}'
    return files


def stage(root: Path, env: dict, dest: Path, run) -> dict:
    """Build the core as the local library so Charon has both MIR profiles.
    Remove its dev-only dependencies; keep the exact production dependency
    and the caller's abort profiles. No changes to Rust or the caller lock.
    """
    lock(root)
    reg = Path(env['CARGO_HOME']) / 'registry'
    archive, = (reg / 'cache').glob('index.crates.io-*/' + CORE + '-' + VERSION + '.crate')
    index = archive.parent.name
    for name in ARCHIVES:
        files = package(reg, index, name)
        if name == 'blake3-servil':
            reexport = b'pub use blake3_servil_core::{BLOCK_LEN, BUILD_VERSION, CHUNK_LEN, ContextKey, Hash, HexError, HexHash, KEY_LEN, Mode, OUT_LEN, initialize};'
            assert files['src/lib.rs'].count(reexport) == 1
        if name == CORE:
            for rel, contents in files.items():
                f = dest / rel
                f.parent.mkdir(exist_ok=True, parents=True)
                with f.open('xb') as stream:
                    stream.write(contents)
    manifest = dest / 'Cargo.toml'
    original = manifest.read_text()
    before = tomllib.loads(original)
    assert set(before['dev-dependencies']) == {'blake3'}
    target, = before['target'].values()
    assert set(target) == {'dev-dependencies'} and set(target['dev-dependencies']) == {'libc'}
    text = original[:original.index('[dev-dependencies.blake3]')] + original[original.index('[lints.clippy]'):]
    text += '\n[profile.dev]\npanic = "abort"\n[profile.release]\npanic = "abort"\n'
    del before['target'], before['dev-dependencies']
    before['profile'].update(dev={'panic': 'abort'}, release={'panic': 'abort'})
    assert tomllib.loads(text) == before
    manifest.write_text(text)
    run(['cargo', 'generate-lockfile', '--offline'], cwd=dest, env=env, out=dest.parent / 'lock.log', timeout=30)
    cargo_lock = (dest / 'Cargo.lock').read_bytes()
    packages = tomllib.loads(cargo_lock.decode())['package']
    version = 'blake3-servil-version'
    assert sorted(packages, key=lambda p: p['name']) == [
        {'name': CORE, 'version': VERSION, 'dependencies': [version]},
        {'name': version, 'version': VERSION, 'source': REGISTRY, 'checksum': ARCHIVES[version]},
    ]
    return {'version': VERSION, 'archives': ARCHIVES, 'index': index,
            'manifest_sha256': sha256(manifest.read_bytes()).hexdigest(), 'lock_sha256': sha256(cargo_lock).hexdigest()}


def source_inputs(path: Path, root: Path, target: str, prof: str, name: str) -> dict:
    """Common profile, target and local source-byte identity for every slice."""
    doc = json.loads(path.read_bytes())
    assert doc['charon_version'] == '0.1.341' and doc['has_errors'] is False
    crate = doc['translated']
    assert crate['crate_name'] == name and crate['preset'] == 'Aeneas'
    info, = crate['target_information']
    cfg = info['value']
    assert info['key'] == target and cfg['arch'] == ('AArch64' if arm(target) else 'X86_64')
    assert cfg['panic_strategy'] == 'Abort' and cfg['target_pointer_size'] == 8 and cfg['is_little_endian']
    assert prof in ('dev', 'release')
    assert crate['runtime_checks'] == dict(ub_checks=prof == 'dev', overflow_checks=prof == 'dev', contract_checks=False)
    inputs = {}
    for f in crate['files']:
        if f and f['crate_name'] == name:
            rel = f['name']['Local']
            src = root / rel
            assert rel not in inputs and src.resolve().is_relative_to(root.resolve()), rel
            data = f['contents'].encode()
            assert data == src.read_bytes(), rel
            inputs[rel] = sha256(data).hexdigest()
    return inputs


def capture(path: Path, root: Path, target: str, prof: str, *, pool: bool) -> dict:
    inputs = source_inputs(path, root, target, prof, 'b3sum' if pool else 'blake3_servil_core')
    needed = {'src/main.rs'} if pool else {
        'src/lib.rs', 'src/throughput.rs', 'src/convenience.rs', 'src/platform.rs', 'src/tree.rs', 'src/ct.rs',
        'src/hasher.rs', 'src/self_test.rs',
    }
    if not pool:
        needed.add('src/trace.rs' if arm(target) else 'src/ffi_chunk_root.rs')
    assert needed == inputs.keys(), inputs.keys()
    return inputs


def templates(folder: Path, expected: dict) -> dict:
    """Check every external signature. Never import template axioms.
    Source spans in doc comments can change under a planted fault.
    """
    assert {p.name for p in folder.glob('*_Template.lean')} == set(expected)
    for file, want in expected.items():
        body = re.sub(r'/-.*?-/', '', (folder / file).read_text(), flags=re.S)
        got = sha256(' '.join(body.split()).encode()).hexdigest()
        assert got == want, f'review {file}: {got}'
    return expected


def surfaces(raw: Path, target: str, pool: bool) -> dict:
    if pool:
        pins = {'FunsExternal_Template.lean': '3e15811995bd06a4ba9c0b5cf43dc223805b5986d9b5d9f126a4fee95cdf5238'}
        expected = set(POOL_CUTS)
    else:
        pins = {
            'TypesExternal_Template.lean': ('8ad8fabea4fc5f760cd68df8e80cc7402d3a1dea1050edb608ac761d1cd1ca61'
                                            if arm(target) else
                                            'aad60df79f86266a192edf2f36cb30eed6cc45b38141c2c03ec25ea74e9955e1'),
            'FunsExternal_Template.lean': ('9dcd5a41a95ceded467ba52dddadcb6b0d4fa228dcd522208e237a3d93871d20'
                                           if arm(target) else
                                           'f94285274675ab91a7c25b85b7059318c696106487472c195ae80c69d55ba2b0'),
        }
        methods = 'tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.'
        expected = {'platform.Platform.compress_in_place', 'ct.eq_32', methods + 'chunks', methods + 'parents',
                    'platform.Sme2Turn.Insts.CoreOpsDropDrop.drop', 'self_test.Failed.Insts.CoreOpsDropDrop.drop',
                    'self_test.run_checks', 'self_test.ensure_slow.getpid', 'self_test.ensure_slow.usleep'}
        if arm(target):
            expected.update({'hash_one_chunk_root', 'prefetch_cold', methods + 'children', methods + 'subtree'})
        else:
            expected.add('chunk_root.chunk_root')
    data = json.loads((raw / 'translation.json').read_bytes())
    assert data['crate'] == ('b3sum' if pool else 'blake3_servil_core')
    assert (data['charon_version'], data['aeneas_version']) == ('0.1.341', 'nightly-2026.12.12-b89ab1e')
    opaque = [f['lean_name'] for f in data['functions'] if f['is_local'] and f['is_opaque']]
    assert sorted(opaque) == sorted(expected), opaque
    return templates(raw, pins)


def match_callers(app: Path, core: Path, pool: Path, index: str) -> list[str]:
    """The four opaque calls must resolve to the transparent bodies
    audited here. For dependency calls rustc supplies the signature's
    start line, not the body end position. Compare like with like.
    """
    def find(folder, name):
        methods = json.loads((folder / 'translation.json').read_bytes())['functions']
        item, = [f for f in methods if f['lean_name'] == name]
        return item

    calls = ('convenience.hash_with', 'Hash.as_bytes', 'Hash.Insts.CoreCmpPartialEqHash.eq', 'use_pool_for')
    origin = f'/cargo/registry/src/{index}/{CORE}-{VERSION}/'
    for name in calls:
        local = name == 'use_pool_for'
        req = find(app, name if local else 'blake3_servil_core.' + name)
        body = find(pool if local else core, ('pool_api.' if local else 'actual_api.') + name)
        assert req['is_opaque'] and req['is_local'] == local and req['lean_file'] == 'FunsExternal_Template.lean'
        assert body['is_local'] and not body['is_opaque'] and body['lean_file'] == 'Funs.lean'
        assert req['rust_name'] == body['rust_name']
        assert req['source']['file'] == ('' if local else origin) + body['source']['file']
        assert req['source']['begin_line'] == body['source']['begin_line']
    return list(calls)


def complete(output: str, funs: str, expected=()) -> str:
    clean = re.sub(r'\033\[[0-9;]*m', '', output)
    assert '[Error' not in clean and 'partial file' not in clean
    warnings = [s for s in clean.splitlines() if '[Warn' in s]
    assert warnings == list(expected), warnings
    body = re.sub(r'/-.*?-/', '', funs, flags=re.S)
    assert not re.search(r'\b(?:sorry|sorryAx|admit|axiom|unsafe|opaque|native_decide)\b', body)
    return body


def translation(output: str, funs: str, pool: bool) -> None:
    body = complete(output, funs, [] if pool else ['[Warn ] ' + ZIP])
    if not pool:
        # Both mixed zip sites use the dictionary and mutable writeback
        # in Api/Calls.lean. Implicit Drop has no executable replacement.
        assert body.count('core.iter.traits.iterator.Iterator.zip.trait_default') == 2
        assert body.count('core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next') == 2
        assert 'CoreOpsDropDrop' not in body


def extract(run, w: Path, app: Path, prof: str, target: str, env: dict, *, pool: bool, fault=None) -> dict:
    """One fresh Charon and Aeneas pass. The only source writes are to a
    disposable archive copy. A control changes a single Rust operation
    there, after authentication, never a dependency in the Cargo cache.
    """
    name, namespace = ('Pool', 'pool_api') if pool else ('Api', 'actual_api')
    raw = w / name
    raw.mkdir()
    gen = w / 'gen' / name
    gen.mkdir(parents=True)
    llbc = raw / (name.lower() + '.llbc')
    result = {}
    with tempfile.TemporaryDirectory(dir=raw) as td:
        tmp = Path(td)
        env = dict(env, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(tmp / 'cargo'), CARGO_INCREMENTAL='0')
        if pool:
            assert fault is None
            root, roots, cuts = app, POOL_ROOTS, POOL_CUTS
        else:
            root = tmp / 'core'
            result['package'] = stage(app, env, root, run)
            if fault:
                rel, old, new = fault
                path = root / rel
                assert rel.startswith('src/') and path.resolve().is_relative_to(root.resolve())
                text = path.read_text()
                assert text.count(old) == 1 and new != old
                path.write_text(text.replace(old, new, 1))
            roots = CORE_ROOTS
            cuts = CORE_CUTS + (ARM_CUTS if arm(target) else ('chunk_root::chunk_root',))
        cmd = ['charon', 'cargo', '--sysroot', 'default', '--preset=aeneas', '--no-dedup-serialized-ast',
               '--dest-file', llbc]
        for start in roots:
            cmd += ['--start-from', start]
        for cut in cuts:
            cmd += ['--opaque', 'crate::' + cut]
        if pool:
            cmd.append('--rustc-arg=-Zno-link')
        cmd += ['--', *(['--bin', 'b3sum'] if pool else ['--lib']), '--locked', '--target', target]
        if prof == 'release':
            cmd.append('--release')
        run(cmd, cwd=root, env=env, out=raw / 'charon.log', timeout=180)
        result['inputs'] = capture(llbc, root, target, prof, pool=pool)
        result['llbc_sha256'] = sha256(llbc.read_bytes()).hexdigest()
        out = run(['aeneas', '-backend', 'lean', '-namespace', namespace, '-split-files',
                   '-no-progress-bar', '-emit-json', '-max-heartbeats', '8000000', '-max-recdepth', '16000',
                   '-print-error-emitters', '-filter-trait-methods', '-dest', raw, llbc],
                  cwd=root, env=env, out=raw / 'aeneas.log', timeout=120)
        types = (raw / 'Types.lean').read_bytes()
        funs = (raw / 'Funs.lean').read_text()
        translation(out, funs, pool)
        result['templates'] = surfaces(raw, target, pool)
        (gen / 'Types.lean').write_bytes(types)
        (gen / 'Funs.lean').write_text(bind(funs, arm=arm(target), pool=pool, release=(prof == 'release')))
        if not pool:
            source = (root / 'src/ct.rs').read_bytes()
            assert result['inputs']['src/ct.rs'] == sha256(source).hexdigest()
            digest, result['comparison'] = core_equality.generate(source.decode(), arm(target))
            (gen / 'Digest.lean').write_bytes(digest)
        result['generated'] = {f.name: sha256(f.read_bytes()).hexdigest() for f in gen.glob('*.lean')}
    return result


def profile_delta(dev: Path, release: Path, target: str) -> dict:
    """Audit the two extracted programs, not a rewrite for Lean. Keep
    each exact width and operand, including the dev-only checked add
    alongside the wrapping add in Arm's prefetch test.
    """
    for file in ('Api/Types', 'Api/Digest', 'Pool/Types', 'Pool/Funs'):
        assert (dev / (file + '.lean')).read_bytes() == (release / (file + '.lean')).read_bytes(), file
    checked = (dev / 'Api/Funs.lean').read_text()
    wrapped = (release / 'Api/Funs.lean').read_text()
    arithmetic = (
        ('U64', 'sub', 'len', '1#u64'), ('U32', 'sub', 'core.num.U64.BITS', '1#u32'),
        ('U32', 'sub', 'i3', 'i4'), ('U64', 'shl', '1#u64', 'i5'), ('U64', 'mul', 'i6', 'i7'),
        ('Usize', 'mul', 'degree', 'CHUNK_LEN'), ('Usize', 'add', 'i3', 'ahead'),
        ('U64', 'add', 'counter', 'i6'), ('Usize', 'add', 'ln', 'rn'),
        ('Usize', 'mul', 'tree.TINY', 'CHUNK_LEN'), ('Usize', 'mul', 'tree.SMALL', 'CHUNK_LEN'),
        ('U16', 'add', 'i', 'i1'),
    )
    ops = {'sub': '-', 'shl': '<<<', 'mul': '*', 'add': '+'}
    pid_shift = 'lift (Std.U64.wrapping_shl 1#u64 (IScalar.hcast .U32 32#i32))'
    assert wrapped.count('wrapping_') == len(arithmetic) + 1 + int(arm(target))
    assert checked.count('wrapping_') == int(arm(target))
    assert wrapped.count(pid_shift) == 1
    wrapped = wrapped.replace(pid_shift, '1#u64 <<< 32#i32', 1)
    for width, op, x, y in arithmetic:
        prefix = 'ok' if (width, op) in (('U64', 'mul'), ('U16', 'add')) else 'lift'
        item = f'{prefix} (Std.{width}.wrapping_{op} {x} {y})'
        assert wrapped.count(item) == 1, item
        wrapped = wrapped.replace(item, f'{x} {ops[op]} {y}', 1)
    if arm(target):
        check = '    let _ ← CHUNK_LEN + 1#usize\n'
        add = '    let i2 ← lift (Std.Usize.wrapping_add CHUNK_LEN 1#usize)'
        assert checked.count(check + add) == wrapped.count(add) == 1
        checked = checked.replace(check + add, add)
    assert checked == wrapped, 'unexpected core profile difference'
    return dict(release_wraps=len(arithmetic) + 1, prefetch_check=arm(target))


# Lean paths use '/' for submodules. Platform.lean and Api/FunsExternal.lean
# are the only two modules whose source depends on the architecture.
PROOFS = (
    'Theorems', 'Split', 'Walk/Cut', 'Walk/Chunks', 'Walk/Codec', 'Walk/Contract', 'Walk/Steps',
    'Walk/Wide', 'Walk/Children', 'Walk/Hash', 'Walk/Model', 'Bytes', 'Key', 'Compare', 'Schedule',
    'Encode', 'Parent', 'Publication', 'Service', 'Platform', 'Serial', 'Modes', 'Short', 'Initialize',
    'Join', 'Report', 'Positioned',
)
API = ('Api/TypesExternal', 'Api/Types', 'Api/Loads', 'Api/Digest', 'Api/Calls', 'Api/FunsExternal', 'Api/Funs')
POOL = ('Pool/Types', 'Pool/FunsExternal', 'Pool/Funs')


def lean_root(ver: Path, module: str, target: str) -> Path:
    if module in ('Platform', 'Api/FunsExternal'):
        return ver / 'core' / ('arm' if arm(target) else 'x86')
    return ver / 'core' if module in PROOFS + API + POOL else ver


CLAIMS = (
    'Schedule.threshold', 'Schedule.decision', 'Schedule.below', 'Schedule.one_worker',
    'CoreDigest.exact_block', 'CoreDigest.bytes', 'CoreDigest.equal', 'CoreDigest.array', 'CoreDigest.slice',
    'Split.left_len', 'Split.walk', 'Split.refused', 'Walk.root_children', 'Walk.hash', 'Walk.realized',
    'OneBlock.KeyLoad.load', 'OneBlock.KeyLoad.layout', 'OneBlock.Encode.output',
    'Serial.parent_call', 'Serial.parent', 'Serial.single_call', 'Serial.wide_threshold',
    'Serial.degree', 'Serial.batches', 'Serial.local_turn', 'Serial.route', 'Serial.short_route',
    'Serial.consistent', 'Serial.on_platform', 'Serial.from_platform', 'Serial.cold', 'Serial.regular',
    'Serial.context', 'Serial.domain_ready', 'Serial.key', 'Serial.hash_with', 'Serial.hash',
    'Serial.short_on', 'Serial.short_from', 'Serial.short_cold', 'Serial.short_regular',
    'Serial.short_context', 'Serial.short_domain', 'Serial.short_key', 'Serial.short_hash_with', 'Serial.short_hash',
    'Launch.tags', 'Launch.low_byte', 'Launch.replace', 'Launch.initial', 'Launch.inspected',
    'Launch.published', 'Launch.premature', 'Launch.owner_value', 'Launch.slow', 'Launch.record_step',
    'Launch.first', 'Launch.reused', 'Launch.too_early', 'Launch.afterInit_eq', 'Launch.afterInit_ok',
    'B3sumVerify.Locked.key_map', 'B3sumVerify.Locked.short_key_map', 'B3sumVerify.Locked.serial_digest',
    'B3sumVerify.Locked.calls', 'B3sumVerify.Locked.digest', 'B3sumVerify.Locked.no_pool',
    'B3sumVerify.Locked.short_serial_digest', 'B3sumVerify.Locked.short_run_ready', 'B3sumVerify.Locked.short_digest',
    'B3sumVerify.Locked.returned', 'B3sumVerify.Locked.verdict', 'B3sumVerify.Locked.quiet',
    'B3sumVerify.Locked.stdout', 'B3sumVerify.Locked.short_verdict', 'B3sumVerify.Locked.short_quiet',
    'B3sumVerify.Locked.short_stdout', 'B3sumVerify.Locked.positioned', 'B3sumVerify.Locked.file_verdict',
    'B3sumVerify.Locked.short_file_verdict',
)
DEFINITIONS = (
    'pool_api.POOL_LEN', 'pool_api.POOL_START_LEN', 'pool_api.try_init_parallel_pool', 'pool_api.use_pool_for',
    'CoreDigest.load', 'CoreDigest.le', 'CoreDigest.eq32', 'actual_api.ct.eq_32', 'actual_api.ct.eq_slice_32',
    'actual_api.Hash.Insts.CoreCmpPartialEqHash.eq', 'actual_api.Hash.Insts.CoreCmpPartialEqArrayU832.eq',
    'actual_api.Hash.Insts.CoreCmpPartialEqSliceU8.eq', 'actual_api.Hash.as_bytes', 'actual_api.convenience.hash',
    'actual_api.OUT_LEN', 'actual_api.Hash.Insts.CoreConvertFromArrayU832.from', 'actual_api.Hash.from_bytes',
    'actual_api.convenience.hash_with', 'actual_api.Mode.key', 'actual_api.Mode.key_and_flags',
    'actual_api.domain.Domain.from_mode', 'actual_api.throughput.context_key',
    'actual_api.platform.words_from_le_bytes_32', 'actual_api.platform.words_from_le_bytes_32_loop.body',
    'actual_api.hash_serial', 'actual_api.hash_serial_from', 'actual_api.hash_serial_cold',
    'actual_api.hash_serial_on', 'actual_api.platform.Platform.simd_degree',
    'actual_api.low_byte_u16', 'actual_api.initialize', 'actual_api.self_test.ensure',
    'actual_api.self_test.ensure_slow', 'actual_api.self_test.ensure_slow_loop.body', 'actual_api.self_test.run',
    'actual_api.platform.is_initialized', 'actual_api.platform.is_initialized_word', 'actual_api.platform.with_platform',
    'actual_api.platform.Platform.detect', 'actual_api.platform.Platform.record',
    'actual_api.platform.Platform.record_loop.body', 'actual_api.platform.Sme2Turn.take',
    'Launch.cold', 'Launch.warm', 'Launch.afterInit', 'Launch.gate',
    'actual_api.tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels',
    'actual_api.tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.chunk_root',
    'actual_api.tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.parent_root',
    'actual_api.tree.hash', 'actual_api.tree.hash_tree', 'actual_api.tree.root_children',
    'actual_api.tree.root_children_with', 'actual_api.tree.children', 'actual_api.tree.children_loop.body',
    'actual_api.tree.wide', 'actual_api.tree.left_len', 'actual_api.throughput.left_len',
    'actual_api.hasher.le_bytes', 'actual_api.hasher.le_bytes_loop.body', 'Serial.modeDomain',
    'B3sumVerify.Locked.variant', 'B3sumVerify.Locked.link', 'B3sumVerify.Locked.run',
    'B3sumVerify.Locked.serial', 'B3sumVerify.Locked.checkRun', 'B3sumVerify.Locked.printRun',
    'B3sumVerify.Locked.shortCheckRun', 'B3sumVerify.Locked.shortPrintRun',
)


def check_record(w: Path, root: Path, data: dict, target: str, prof: str, home: Path) -> None:
    """A retained controls baseline must still identify the same source,
    library, boundary methods, generated definitions and operands.
    """
    lock(root)
    record = data['core']['package']
    assert record['version'] == VERSION and record['archives'] == ARCHIVES
    index = record['index']
    assert re.fullmatch(r'index\.crates\.io-[0-9a-f]+', index)
    for crate in ARCHIVES:
        package(home / 'registry', index, crate)
    src = home / 'registry/src' / index / (CORE + '-' + VERSION)
    assert data['joined'] == match_callers(w / 'raw', w / 'Api', w / 'Pool', index)
    for pool, part in ((True, 'Pool'), (False, 'Api')):
        receipt = data['pool' if pool else 'core']
        raw, gen = w / part, w / 'gen' / part
        llbc = raw / (part.lower() + '.llbc')
        assert receipt['llbc_sha256'] == sha256(llbc.read_bytes()).hexdigest()
        assert receipt['inputs'] == capture(llbc, root if pool else src, target, prof, pool=pool)
        assert receipt['templates'] == surfaces(raw, target, pool)
        assert (gen / 'Types.lean').read_bytes() == (raw / 'Types.lean').read_bytes()
        funs = (raw / 'Funs.lean').read_text()
        translation((raw / 'aeneas.log').read_text(), funs, pool)
        assert (gen / 'Funs.lean').read_text() == bind(funs, arm=arm(target), pool=pool, release=(prof == 'release'))
        assert receipt['generated'] == {f.name: sha256(f.read_bytes()).hexdigest() for f in gen.glob('*.lean')}
    result, meta = core_equality.generate((src / 'src/ct.rs').read_text(), arm(target))
    assert (w / 'gen/Api/Digest.lean').read_bytes() == result and data['core']['comparison'] == meta
