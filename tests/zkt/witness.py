"""Witness-only checks: run a circuit's witness generator (circom wasm) on an input, and report either the
public output (the Merkle root) or the exact failing assert: template, file, line and source text.

No proving, no setup, no lock: this is what makes the per-constraint-group vectors fast.
"""
import glob, json, os, re, subprocess, tempfile
from .common import ROOT, WORK

CIRCUITS = {
    'multiplier':       os.path.join(ROOT, 'stage0-gate', 'build'),
    'universal_policy': os.path.join(ROOT, 'level1-universal', 'build'),
    'blind_policy':     os.path.join(ROOT, 'level2-blind', 'build'),
    'change_policy':    os.path.join(ROOT, 'level1-universal', 'change', 'build'),
    'nested_change':    os.path.join(ROOT, 'level2-blind', 'nested', 'change', 'build'),
}
SOURCE_DIRS = [os.path.join(ROOT, d) for d in ('stage0-gate/circuit', 'level1-universal/circuit', 'level2-blind/circuit',
                                                 'toolchain/node_modules/circomlib/circuits', 'vendor/circom-ecdsa/circuits')]
# a circuit's own source directory is searched first (helper templates such as BitsBE or LimbsToBitsBE exist in
# several circuit files, at different lines)
OWN_SOURCES = {'change_policy': os.path.join(ROOT, 'level1-universal', 'change', 'circuit'),
               'nested_change': os.path.join(ROOT, 'level2-blind', 'nested', 'change', 'circuit')}
_index = {}


def wasm(circuit):
    base = os.environ.get('ZKT_WASM_DIR') or CIRCUITS[circuit]     # reproduce.sh --scratch points here
    return os.path.join(base, f'{circuit}_js', f'{circuit}.wasm')


def template_index(circuit=None):
    """template name -> source file (circom reports 'Error in template <Name>_<id> line: <n>')."""
    if circuit not in _index:
        idx = {}
        for d in ([OWN_SOURCES[circuit]] if circuit in OWN_SOURCES else []) + SOURCE_DIRS:
            for f in glob.glob(os.path.join(d, '**', '*.circom'), recursive=True):
                for m in re.finditer(r'^\s*template\s+(\w+)\s*\(', open(f, errors='replace').read(), re.M):
                    idx.setdefault(m.group(1), f)
        _index[circuit] = idx
    return _index[circuit]


def read_wtns(path, upto=2):
    """The first `upto` witness values of a .wtns file (index 0 is the constant 1, index 1 the first output)."""
    b = open(path, 'rb').read()
    assert b[:4] == b'wtns'
    nsec = int.from_bytes(b[8:12], 'little')
    pos, n8, data = 12, None, None
    for _ in range(nsec):
        typ = int.from_bytes(b[pos:pos + 4], 'little'); size = int.from_bytes(b[pos + 4:pos + 12], 'little'); pos += 12
        if typ == 1:
            n8 = int.from_bytes(b[pos:pos + 4], 'little')
        elif typ == 2:
            data = b[pos:pos + size]
        pos += size
    return [int.from_bytes(data[i * n8:(i + 1) * n8], 'little') for i in range(upto)]


def run(circuit, inp: dict, tag='w'):
    """-> {'ok': True, 'root': int} or {'ok': False, 'template', 'file', 'line', 'source', 'raw'}"""
    os.makedirs(WORK, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        ip, wp = os.path.join(td, 'input.json'), os.path.join(td, 'out.wtns')
        json.dump({k: v for k, v in inp.items()}, open(ip, 'w'))
        js = os.path.join(os.path.dirname(wasm(circuit)), 'generate_witness.js')
        r = subprocess.run(['node', js, wasm(circuit), ip, wp], capture_output=True, text=True)
        if r.returncode == 0 and os.path.exists(wp):
            return {'ok': True, 'root': read_wtns(wp)[1]}
    err = r.stdout + r.stderr
    stack = []
    for m in re.finditer(r'Error in template (\w+?)_\d+ line: (\d+)', err):     # innermost first
        tmpl, line = m.group(1), int(m.group(2))
        f = template_index(circuit).get(tmpl)
        src = open(f).read().splitlines()[line - 1].strip() if f else None
        stack.append({'template': tmpl, 'file': os.path.relpath(f, ROOT) if f else None, 'line': line, 'source': src})
    if not stack:
        return {'ok': False, 'template': None, 'file': None, 'line': None, 'source': None, 'stack': [], 'raw': err[-400:]}
    return {'ok': False, **stack[0], 'stack': stack}


def check(vector, got, expected_root=None):
    """A vector expects one of:
        ('ok',)                              witness exists and its root equals expected_root
        ('root_mismatch',)                   witness exists, but its root is NOT expected_root (the program's
                                             pinned commitment / the co-signer's own view would refuse it)
        ('assert', template, source_snippet[, caller_snippet])
                                             witness generation fails at exactly that line (and, for a shared
                                             template such as Num2Bits, is called from exactly that line)
    """
    exp = vector['expect']
    if exp[0] == 'ok':
        return got['ok'] and got['root'] == expected_root
    if exp[0] == 'root_mismatch':
        return got['ok'] and got['root'] != expected_root
    if got['ok'] or got['template'] != exp[1] or exp[2] not in (got['source'] or ''):
        return False
    return len(exp) < 4 or (len(got['stack']) > 1 and exp[3] in (got['stack'][1]['source'] or ''))
