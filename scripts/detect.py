#!/usr/bin/env python3
"""Detector for security smells in Qiskit programs (Python files and notebooks).

QS1  hard-coded provider credential             (CWE-798)
QS2  credential in notebook output              (CWE-532 / CWE-312)
QS3  deserialising data of uncontrolled origin  (CWE-502)   loaders: qpy, pickle, numpy, torch, yaml
QS4  dynamically assembled OpenQASM             (CWE-74 / CWE-94)
QS5  weakened transport security to a provider  (CWE-295 / CWE-319)
QS6  SDK fixed to a release under advisory      (CWE-1395)

Every finding has a `level`. A `smell` satisfies the definition above. An `indicator` records exposure
without the weakness condition: a loader call whose input the program controls (or whose origin could not
be resolved), and an install command that leaves the version open.

The detector never writes or prints a credential value. A credential literal is reduced to
(class, length, keyed tag); the key lives in memory only, so tags cannot be linked across runs.

Usage: detect.py CORPUS_DIR OUT_DIR
"""
import ast, hashlib, hmac, json, math, os, re, secrets, shlex, sys, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advisories  # noqa: E402  (table of Qiskit SDK security bulletins)

DETECTOR_VERSION = '2.0'

RUN_KEY = secrets.token_bytes(32)


def tag(value):
    return hmac.new(RUN_KEY, value.encode('utf-8', 'replace'), hashlib.sha256).hexdigest()[:12]


def entropy(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


PLACEHOLDER_RE = re.compile(
    r'(?i)your|token|api[_\- ]?key|apikey|secret|xxx|\*\*\*|<|>|\{|\}|\.\.\.|here|insert|paste|replace|placeholder|'
    r'example|dummy|fake|test|todo|none|null|enter|change|my[_\- ]|sample|demo|password|abc123|123456|foo|bar')
HEX128 = re.compile(r'[0-9a-fA-F]{128}')
KEY44 = re.compile(r'[A-Za-z0-9_\-]{44}')


def classify_secret(value):
    v = value.strip()
    if v == '':
        return 'empty'
    if HEX128.fullmatch(v) and len(set(v.lower())) >= 8:
        return 'ibm_legacy'
    if KEY44.fullmatch(v) and entropy(v) >= 4.0 and re.search(r'[a-z]', v) and re.search(r'[A-Z]', v) and re.search(r'\d', v):
        return 'ibm_cloud'
    if len(v) < 16 or ' ' in v or len(set(v)) <= 4 or PLACEHOLDER_RE.search(v):
        return 'placeholder'
    classes = sum(bool(re.search(p, v)) for p in (r'[a-z]', r'[A-Z]', r'\d'))
    if len(v) >= 20 and entropy(v) >= 3.0 and classes >= 2:
        return 'other_secret'
    return 'placeholder'


PLAUSIBLE = {'ibm_legacy', 'ibm_cloud', 'other_secret'}

# callee tail name -> (keyword names carrying the credential, positional index or None, provider)
CRED_SINKS = {
    'save_account': (('token',), 0, 'ibm'),
    'enable_account': (('token',), 0, 'ibm'),
    'update_account': (('token',), 0, 'ibm'),
    'QiskitRuntimeService': (('token',), 1, 'ibm'),
    'IBMRuntimeService': (('token',), None, 'ibm'),
    'IBMProvider': (('token',), 0, 'ibm'),
    'IBMExperimentService': (('token',), None, 'ibm'),
    'IBMServerlessClient': (('token',), None, 'ibm'),
    'ServerlessClient': (('token',), None, 'ibm'),
    'QiskitFunctionsCatalog': (('token',), None, 'ibm'),
    'IonQProvider': (('token',), 0, 'ionq'),
    'AQTProvider': (('access_token',), 0, 'aqt'),
    'IQMProvider': (('token',), None, 'iqm'),
    'QbraidProvider': (('api_key',), 0, 'qbraid'),
}
IMPLICIT_AUTH = {'load_account'}
EXT_CALLS = {
    'os.getenv': 'env', 'os.environ.get': 'env', 'environ.get': 'env', 'getenv': 'env',
    'getpass.getpass': 'prompt', 'getpass': 'prompt', 'input': 'prompt', 'raw_input': 'prompt',
    'userdata.get': 'config', 'google.colab.userdata.get': 'config', 'keyring.get_password': 'config',
    'dotenv_values': 'config', 'dotenv.dotenv_values': 'config', 'config': 'config', 'decouple.config': 'config',
    'json.load': 'file', 'json.loads': 'file', 'yaml.safe_load': 'file', 'open': 'file', 'toml.load': 'file',
    'configparser.ConfigParser': 'file',
}
DESER = {
    'pickle.load': 'pickle', 'pickle.loads': 'pickle', 'pickle.Unpickler': 'pickle', 'cPickle.load': 'pickle',
    'cPickle.loads': 'pickle', '_pickle.load': 'pickle', '_pickle.loads': 'pickle', 'dill.load': 'pickle',
    'dill.loads': 'pickle', 'cloudpickle.load': 'pickle', 'cloudpickle.loads': 'pickle', 'joblib.load': 'pickle',
    'pandas.read_pickle': 'pickle', 'shelve.open': 'pickle', 'marshal.load': 'pickle', 'marshal.loads': 'pickle',
    'jsonpickle.decode': 'pickle', 'torch.load': 'torch', 'numpy.load': 'numpy', 'yaml.load': 'yaml',
    'yaml.unsafe_load': 'yaml', 'yaml.full_load': 'yaml',
    'qiskit.qpy.load': 'qpy', 'qiskit.circuit.qpy_serialization.load': 'qpy', 'qiskit.qpy.interface.load': 'qpy',
}
DUMPS = {'pickle': ('pickle.dump', 'pickle.dumps', 'dill.dump', 'dill.dumps', 'joblib.dump', 'cloudpickle.dump',
                    'cloudpickle.dumps', 'cPickle.dump', 'to_pickle'),
         'qpy': ('qiskit.qpy.dump', 'qiskit.circuit.qpy_serialization.dump', 'qiskit.qpy.interface.dump'),
         'numpy': ('numpy.save', 'numpy.savez', 'numpy.savez_compressed'), 'torch': ('torch.save',),
         'yaml': ('yaml.dump', 'yaml.safe_dump')}
QASM_SINKS = {'from_qasm_str': 0, 'qiskit.qasm2.loads': 0, 'qiskit.qasm3.loads': 0}
QASM_ROUNDTRIP = {'qasm', 'dumps', 'to_qasm', 'to_qasm3', 'export', 'draw'}
HTTP_CALLS = {'requests.get', 'requests.post', 'requests.put', 'requests.delete', 'requests.request', 'requests.patch',
              'requests.Session', 'httpx.get', 'httpx.post', 'httpx.Client', 'httpx.AsyncClient'}
INSTALL_RE = re.compile(r'^\s*[!%]{1,2}\s*(?:\{?sys\.executable\}?\s+-m\s+|python[\d.]*\s+-m\s+)?(?:pip[\d.]*|uv\s+pip)\s+install\s+(.*)$')
INSTALL_IN_STR = re.compile(r'(?:pip[\d.]*|uv\s+pip)\s+install\s+(.+)')
OPT_WITH_ARG = {'-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url', '-f',
                '--find-links', '-t', '--target', '--prefix', '--root', '--platform', '--python-version',
                '--implementation', '--abi', '--progress-bar', '--src', '--upgrade-strategy', '--trusted-host',
                '--cache-dir', '--log', '--proxy', '--retries', '--timeout', '--exists-action', '--cert',
                '--client-cert', '--no-binary', '--only-binary', '--global-option', '--config-settings', '-C'}
REQ_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(.*)$')
OUT_TOKEN_CTX = re.compile(r"(?i)(?:token|api[_ ]?key|apikey)['\"]?\s*[:=,]\s*['\"]?([0-9a-fA-F]{128}|[A-Za-z0-9_\-]{44})(?![A-Za-z0-9_\-])")
OUT_BARE128 = re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{128}(?![0-9a-fA-F])')
# A credential-format literal outside a sink call counts only on a line that also names a credential.
LEX_CTX = re.compile(r'(?i)token|api[_\- ]?key|apikey|save_account|enable_account|IBMQ|IBMProvider|QiskitRuntimeService|credential')
LEX_CTX_STRICT = re.compile(r'(?i)token|api[_\- ]?key|apikey')
LEX_HEX = re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{128}(?![0-9a-fA-F])')
LEX_44 = re.compile(r'(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{44}(?![A-Za-z0-9_\-])')
LEX_ASSIGN = re.compile(r'^\s*[A-Za-z_][\w.\[\]\'"]*\s*(?::\s*[\w.\[\]]+\s*)?=\s*[rbuRBU]{0,2}[\'"]')

# Where the input of a loader call comes from.
OPENERS = {'open', 'io.open', 'gzip.open', 'bz2.open', 'lzma.open', 'codecs.open', 'builtins.open'}
MEMORY_TAILS = {'BytesIO', 'StringIO', 'TemporaryFile', 'NamedTemporaryFile', 'SpooledTemporaryFile', 'mkstemp', 'mkdtemp',
                'TemporaryDirectory', 'mktemp', 'gettempdir', 'dumps'}
REMOTE_TAILS = {'urlopen', 'urlretrieve', 'hf_hub_download', 'snapshot_download', 'cached_download', 'get_object',
                'download_file', 'download_fileobj', 'download', 'wget', 'recv', 'recv_bytes', 'get_file'}
PATH_FUNCS = {'os.path.join', 'os.path.abspath', 'os.path.expanduser', 'os.path.realpath', 'os.path.normpath',
              'os.path.dirname', 'os.path.expandvars', 'os.fspath', 'os.path.basename', 'os.path.relpath', 'str', 'bytes',
              'pathlib.Path', 'pathlib.PurePath', 'Path', 'PurePath', 'pathlib.PosixPath', 'PosixPath'}
LISTING_TAILS = {'glob', 'iglob', 'rglob', 'iterdir', 'listdir', 'scandir', 'walk', 'sorted', 'list', 'reversed', 'iter',
                 'next', 'enumerate', 'tqdm', 'zip', 'set', 'tuple'}
RECEIVER_TAILS = {'read', 'read_bytes', 'read_text', 'getvalue', 'getbuffer', 'strip', 'rstrip', 'lstrip', 'resolve',
                  'absolute', 'expanduser', 'with_suffix', 'with_name', 'joinpath', 'format', 'lower', 'upper', 'as_posix',
                  'encode', 'decode', 'replace', 'open', 'readline', 'readlines', 'splitlines', 'split', 'items', 'values',
                  'keys', 'copy', 'seek'}
FIRST_ARG_TAILS = {'b64decode', 'urlsafe_b64decode', 'standard_b64decode', 'decompress', 'fromhex', 'unhexlify', 'BytesIO',
                   'StringIO', 'BufferedReader', 'TextIOWrapper', 'GzipFile'}
DATA_KW = ('file', 'filename', 'file_obj', 'path', 'f', 'filepath', 'filepath_or_buffer', 'stream', 'data', 's',
           'bytes_object', 'buffer', 'fp', 'io', 'name')


def origin_category(labels):
    """Collapse origin labels to one category. `caller` and `remote` are outside the program's control."""
    if 'remote' in labels:
        return 'remote'
    if labels & {'param', 'argv', 'env', 'prompt'}:
        return 'caller'
    if 'unresolved' in labels or not labels:
        return 'unresolved'
    if 'literal' in labels:
        return 'literal'
    return 'memory'


NON_PY_CELL = re.compile(r'^\s*%%\s*(bash|sh|script|writefile|html|javascript|js|latex|markdown|cmd|system|perl|ruby|sql|file|svg|qsharp|R)\b', re.I)
TEST_RE = re.compile(r'(^|/)(tests?|testing|unittests?)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$', re.I)
DOC_RE = re.compile(r'(^|/)(docs?|documentation|tutorials?|examples?|demos?|notebooks?|samples?|how[-_]?tos?|workshops?|labs?|exercises?)(/|$)', re.I)


def role_of(path, kind):
    if TEST_RE.search(path):
        return 'test'
    if kind == 'ipynb' or DOC_RE.search(path):
        return 'docs'
    return 'src'


OTHER_VENDOR = {'IonQProvider', 'AQTProvider', 'IQMProvider', 'QbraidProvider'}


def api_generation(q, tail):
    """Which account interface a credential sink belongs to."""
    parts = (q or '').split('.')
    if 'IBMQ' in parts or tail in ('enable_account', 'load_account', 'update_account'):
        return 'ibmq'
    if 'IBMProvider' in parts:
        return 'ibm_provider'
    if tail in OTHER_VENDOR:
        return 'other_vendor'
    if tail == 'save_account' and not ({'QiskitRuntimeService', 'IBMRuntimeService'} & set(parts)):
        return 'unresolved_receiver'
    return 'runtime'


def qiskit_family(name):
    n = name.lower().replace('_', '-')
    return n == 'qiskit' or n.startswith('qiskit-')


def parse_version(v):
    m = re.match(r'^(\d+)(?:\.(\d+))?(?:\.(\d+))?', v)
    if not m:
        return None
    return tuple(int(x) if x else 0 for x in m.groups())


def classify_req(tok):
    """Return (name, kind, version) for one requirement token of a pip install command."""
    t = tok.strip().strip('\'"')
    if not t or t.startswith('#'):
        return None
    low = t.lower()
    if low.startswith(('git+', 'http://', 'https://', 'hg+', 'svn+')) or '://' in low:
        m = re.search(r'(?:#egg=|/)([A-Za-z0-9._\-]+?)(?:\.git)?(?:@[^#]*)?(?:#.*)?$', t)
        return (m.group(1) if m else t, 'vcs_url', None)
    if t in ('.', '..') or t.startswith(('./', '../', '/', '~')) or low.endswith(('.whl', '.tar.gz', '.zip')):
        return (t, 'local', None)
    m = REQ_RE.match(t)
    if not m:
        return None
    name, spec = m.group(1), m.group(3).strip()
    if spec.startswith('@'):
        return (name, 'vcs_url', None)
    spec = spec.split(';')[0].strip()
    if not spec:
        return (name, 'unpinned', None)
    if spec.startswith('==') and '*' not in spec and ',' not in spec:
        return (name, 'exact', spec.lstrip('=').strip())
    if '<' in spec and '>' not in spec and '==' not in spec:
        return (name, 'upper_bound', None)
    return (name, 'range', None)


def parse_install(rest):
    cut = re.split(r'\s(?:&&|\|\||;|\|)\s|\s#', rest)[0]
    cut = re.sub(r'\s+[12]?>\s*\S+', ' ', cut)
    try:
        toks = shlex.split(cut, posix=True)
    except ValueError:
        toks = cut.split()
    reqs, skip, flags = [], False, []
    for t in toks:
        if skip:
            skip = False
            continue
        if t.startswith('-'):
            flags.append(t.split('=')[0])
            if t in OPT_WITH_ARG:
                skip = True
            continue
        if t.startswith('$') or t.startswith('{'):
            continue
        r = classify_req(t)
        if r:
            reqs.append(r)
    return reqs, flags


class Source:
    """A Python file or a notebook reduced to one synthetic Python text with stable line numbers."""

    def __init__(self, raw, kind):
        self.kind = kind
        self.magics = []   # (line, text)
        self.outputs = []  # (cell index, text)
        self.cell_of_line = {}
        self.lang = 'python'
        self.failed_cells = 0
        self.n_cells = 0
        if kind == 'py':
            self.text = raw
            self.raw_lines = raw.split('\n')
            for i, l in enumerate(self.raw_lines, 1):
                if l.lstrip().startswith(('!', '%')) and ('pip' in l or 'conda' in l):
                    self.magics.append((i, l))
            return
        nb = json.loads(raw)
        self.lang = nb.get('lang') or 'python'
        lines = []
        self.raw_lines = []
        self.cell_ranges = []
        for ci, c in enumerate(nb.get('cells', [])):
            src = c.get('src') or ''
            if c.get('out'):
                self.outputs.append((ci, c['out']))
            start = len(lines) + 1
            cl = src.split('\n')
            nonpy = bool(cl and NON_PY_CELL.match(cl[0]))
            for l in cl:
                ln = len(lines) + 1
                self.raw_lines.append(l)
                s = l.lstrip()
                if s.startswith(('!', '%')) or nonpy:
                    if 'install' in l:
                        self.magics.append((ln, l if not nonpy else '!' + l.strip()))
                    indent = l[:len(l) - len(s)]
                    lines.append(indent + 'pass')
                else:
                    lines.append(l)
                self.cell_of_line[ln] = ci
            self.cell_ranges.append((start, len(lines)))
            lines.append('')
            self.raw_lines.append('')
        self.n_cells = len(self.cell_ranges)
        self.text = '\n'.join(lines)

    def parse(self):
        try:
            return ast.parse(self.text), 'ok'
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            pass
        if self.kind != 'ipynb':
            return None, 'fail'
        lines = self.text.split('\n')
        for (a, b) in self.cell_ranges:
            chunk = '\n'.join(lines[a - 1:b])
            try:
                ast.parse(chunk)
            except Exception:
                self.failed_cells += 1
                for i in range(a - 1, b):
                    lines[i] = ''
        self.text = '\n'.join(lines)
        try:
            return ast.parse(self.text), ('partial' if self.failed_cells else 'ok')
        except Exception:
            return None, 'fail'


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    if isinstance(node, ast.Call):
        base = dotted(node.func)
        if base:
            parts.append(base + '()')
            return '.'.join(reversed(parts))
    return None


class Analyzer:
    """Imports, assignments and call sites of one file.

    Names are resolved without regard to statement order, but with regard to scope: a name used inside a
    function is looked up among the assignments of that function, then of the enclosing functions, then of the
    module. Only if it is assigned in none of these do the assignments made elsewhere in the file apply.
    """

    def __init__(self, tree):
        self.alias = {}
        self.modules = set()
        self.assign = collections.defaultdict(list)   # name -> [(scope, value node)]
        self.params = {}                              # id(function) -> {parameter: [default nodes]}
        self.parent_scope = {}                        # id(function) -> enclosing function or None
        self.calls = []                               # (call node, scope)
        self.imported_names = set()
        self.bind2 = collections.defaultdict(list)    # name -> [(scope, node, first line, last line)] from
        #                                               `with ... as`, loop targets and tuple unpacking
        self.funcs = collections.defaultdict(list)    # function name -> [definition nodes]
        self.notebook = False                         # set by the caller; enables call-site lookup of parameters
        stack = [(tree, None)]
        while stack:
            n, scope = stack.pop()
            inner = scope
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.modules.add(a.name)
                    if a.asname:
                        self.alias[a.asname] = a.name
                    else:
                        self.alias.setdefault(a.name.split('.')[0], a.name.split('.')[0])
            elif isinstance(n, ast.ImportFrom):
                mod = n.module or ''
                self.modules.add(mod)
                for a in n.names:
                    self.alias[a.asname or a.name] = (mod + '.' + a.name) if mod else a.name
                    self.imported_names.add(a.asname or a.name)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    self._bind(t, n.value, scope)
                    if isinstance(t, (ast.Tuple, ast.List)) and not isinstance(n.value, (ast.Tuple, ast.List)):
                        for e in t.elts:
                            if isinstance(e, ast.Name):
                                self.bind2[e.id].append((scope, n.value, n.lineno, n.lineno))
            elif isinstance(n, ast.AnnAssign) and n.value is not None:
                self._bind(n.target, n.value, scope)
            elif isinstance(n, ast.NamedExpr):
                self._bind(n.target, n.value, scope)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if isinstance(it.optional_vars, ast.Name):
                        self.bind2[it.optional_vars.id].append((scope, it.context_expr, n.lineno, n.end_lineno or n.lineno))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                targets = n.target.elts if isinstance(n.target, (ast.Tuple, ast.List)) else [n.target]
                lo = getattr(n, 'lineno', None) or getattr(n.iter, 'lineno', 0)
                hi = getattr(n, 'end_lineno', None) or getattr(n.iter, 'end_lineno', lo) or lo
                for t in targets:
                    if isinstance(t, ast.Name):
                        self.bind2[t.id].append((scope, n.iter, lo, hi))
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.funcs[n.name].append(n)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                a = n.args
                pos = list(a.posonlyargs) + list(a.args)
                defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
                ps = {}
                for p, d in zip(pos, defaults):
                    ps.setdefault(p.arg, []).append(d)
                for p, d in zip(a.kwonlyargs, a.kw_defaults):
                    ps.setdefault(p.arg, []).append(d)
                for p in (a.vararg, a.kwarg):
                    if p is not None:
                        ps.setdefault(p.arg, []).append(None)
                self.params[id(n)] = ps
                self.parent_scope[id(n)] = scope
                inner = n
            if isinstance(n, ast.Call):
                self.calls.append((n, scope))
            for ch in ast.iter_child_nodes(n):
                stack.append((ch, inner))
        self.calls.sort(key=lambda t: (t[0].lineno, t[0].col_offset))
        for k in self.assign:
            self.assign[k].sort(key=lambda t: (getattr(t[1], 'lineno', 0), getattr(t[1], 'col_offset', 0)))

    def _bind(self, target, value, scope):
        if isinstance(target, ast.Name):
            self.assign[target.id].append((scope, value))
        elif isinstance(target, ast.Attribute):
            d = dotted(target)
            if d:
                self.assign[d].append((scope, value))
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) \
                and len(target.elts) == len(value.elts):
            for t, v in zip(target.elts, value.elts):
                self._bind(t, v, scope)

    def _lookup(self, key, scope, is_name):
        """Assignments that can reach a use of `key` in `scope`."""
        every = self.assign.get(key, [])
        if not every or not is_name:
            return every
        sc = scope
        while True:
            local = [(s, v) for (s, v) in every if s is sc]
            if local:
                return local
            if sc is None:
                break
            if key in self.params.get(id(sc), {}):
                return []
            sc = self.parent_scope.get(id(sc))
        return every

    # ------------------------------------------------------------------ origin of loader input
    def _param_origin(self, func, name, depth, seen):
        """A parameter is caller-supplied. In a notebook, a function is not an importable interface, so the
        arguments passed at its call sites in the same notebook are followed one level."""
        if not self.notebook or not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return {'param'}
        a = func.args
        names = [x.arg for x in list(a.posonlyargs) + list(a.args)]
        out, sites = set(), 0
        for c, sc in self.calls:
            if not (isinstance(c.func, ast.Name) and c.func.id == func.name):
                continue
            sites += 1
            val = kw(c, (name,))
            if val is None and name in names and names.index(name) < len(c.args) \
                    and not any(isinstance(x, ast.Starred) for x in c.args):
                val = c.args[names.index(name)]
            if val is None:
                d = [x for x in self.params.get(id(func), {}).get(name, []) if x is not None]
                out |= self.origin(d[0], self.parent_scope.get(id(func)), depth + 1, seen) if d else {'unresolved'}
            else:
                out |= self.origin(val, sc, depth + 1, seen)
        return out if sites else {'param'}

    def origin(self, node, scope, depth=0, seen=frozenset()):
        """Labels for where a path, file object or byte string comes from:
        literal, memory, param, argv, env, prompt, remote, unresolved."""
        U = {'unresolved'}
        if node is None or depth > 8:
            return set(U)
        rec = lambda x, sc=scope, sn=seen: self.origin(x, sc, depth + 1, sn)
        if isinstance(node, ast.Constant):
            return {'literal'} if isinstance(node.value, (str, bytes)) else set(U)
        if isinstance(node, ast.JoinedStr):
            out = set()
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    out |= rec(v.value)
            return out or {'literal'}
        if isinstance(node, ast.BinOp):
            return rec(node.left) | rec(node.right)
        if isinstance(node, ast.IfExp):
            return rec(node.body) | rec(node.orelse)
        if isinstance(node, ast.BoolOp):
            out = set()
            for v in node.values:
                out |= rec(v)
            return out
        if isinstance(node, ast.Starred):
            return rec(node.value)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            out = set()
            for v in node.elts:
                out |= rec(v)
            return out or {'literal'}
        if isinstance(node, ast.Subscript):
            d = dotted(node.value) or ''
            if d.endswith('argv'):
                return {'argv'}
            if 'environ' in d:
                return {'env'}
            return rec(node.value)
        if isinstance(node, ast.Name):
            key = node.id
            if key == '__file__':
                return {'literal'}
            if key in seen:
                return set(U)
            sn = seen | {key}
            out = set()
            use = getattr(node, 'lineno', 0)
            # bindings as (scope, value, first line, last line); a plain assignment spans its own line
            every = [(s, v, getattr(v, 'lineno', 0), getattr(v, 'lineno', 0)) for (s, v) in self.assign.get(key, [])] \
                + list(self.bind2.get(key, []))
            sc = scope
            while True:
                near = [b for b in every if b[0] is sc]
                if near:
                    # a `with` or loop that encloses the use wins; otherwise the nearest binding above the use;
                    # if nothing precedes the use, all bindings of the scope are possible
                    inside = [b for b in near if b[2] < b[3] and b[2] <= use <= b[3]]
                    before = [b for b in near if b[2] <= use]
                    pick = [max(inside, key=lambda b: b[2])] if inside else ([max(before, key=lambda b: b[2])] if before else near[:6])
                    for b in pick:
                        out |= self.origin(b[1], b[0], depth + 1, sn)
                    return out or set(U)
                if sc is None:
                    break
                if key in self.params.get(id(sc), {}):
                    return self._param_origin(sc, key, depth, sn) or set(U)
                sc = self.parent_scope.get(id(sc))
            for b in every[:6]:               # bound only inside other functions
                out |= self.origin(b[1], b[0], depth + 1, sn)
            return out or set(U)
        if isinstance(node, ast.Attribute):
            key = dotted(node)
            if key and key in self.assign and key not in seen:
                out = set()
                for (s, v) in self.assign[key][:6]:
                    out |= self.origin(v, s, depth + 1, seen | {key})
                return out or set(U)
            return rec(node.value)
        if isinstance(node, ast.Call):
            q, tail = self.qual(node.func)
            args = [a for a in node.args]
            method = isinstance(node.func, ast.Attribute)
            if q in OPENERS or (tail == 'open' and not method):
                first = args[0] if args else kw(node, ('file', 'filename', 'name'))
                return rec(first)
            if tail in ('parse_args', 'parse_known_args'):
                return {'argv'}
            if q in EXT_CALLS and EXT_CALLS[q] == 'env' or tail == 'getenv' or (q or '').startswith('os.environ'):
                return {'env'}
            if q in ('input', 'getpass.getpass') or tail == 'getpass':
                return {'prompt'}
            if (q or '').split('.')[0] in ('requests', 'httpx', 'urllib3', 'aiohttp', 'boto3', 'botocore', 'paramiko', 'ftplib',
                                           'socket', 'huggingface_hub') or (q or '').startswith('urllib.request') \
                    or tail in REMOTE_TAILS:
                return {'remote'}
            if tail in FIRST_ARG_TAILS and args:
                return rec(args[0])
            if tail in MEMORY_TAILS:
                return {'memory'}
            if q in PATH_FUNCS or (q or '').startswith('os.path.') or tail in LISTING_TAILS:
                out = set()
                for a in args:
                    out |= rec(a)
                if method and tail in LISTING_TAILS:
                    out |= rec(node.func.value)
                return out or ({'literal'} if q in ('os.getcwd', 'pathlib.Path', 'Path') else set(U))
            if q in ('os.getcwd', 'pathlib.Path.cwd', 'Path.cwd', 'pathlib.Path.home', 'Path.home'):
                return {'literal'}
            if method and tail in RECEIVER_TAILS:
                out = rec(node.func.value)
                if tail in ('joinpath', 'format', 'replace'):
                    for a in args:
                        out |= rec(a)
                return out
            return set(U)
        return set(U)

    def qual(self, func):
        """Qualified dotted name of a callee, with import aliases expanded where possible."""
        d = dotted(func)
        if not d:
            # receiver is not a plain name (a literal, a subscript, ...): only the method name is known
            return None, (func.attr if isinstance(func, ast.Attribute) else None)
        head, _, rest = d.partition('.')
        tail = d.rsplit('.', 1)[-1]
        if head in self.alias:
            d = self.alias[head] + ('.' + rest if rest else '')
        return d, tail

    def is_qiskit(self):
        for m in self.modules:
            if m == 'qiskit' or m.startswith('qiskit.') or m.startswith('qiskit_') or m.startswith('azure.quantum.qiskit'):
                return True
        return False

    def resolve(self, node, depth=0, seen=None, scope=None):
        """Resolve an expression to a list of ('lit', str) | ('ext', kind) | ('param',) | ('dyn',) | ('unknown',)."""
        seen = seen or set()
        if depth > 6 or node is None:
            return [('unknown',)]
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return [('lit', node.value)]
            if isinstance(node.value, bytes):
                return [('lit', node.value.decode('utf-8', 'replace'))]
            return [('unknown',)]
        if isinstance(node, ast.JoinedStr):
            out = ''
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    out += v.value
                elif isinstance(v, ast.FormattedValue):
                    r = self.resolve(v.value, depth + 1, seen, scope)
                    if len(r) == 1 and r[0][0] == 'lit':
                        out += r[0][1]
                    else:
                        return [('dyn',)]
                else:
                    return [('dyn',)]
            return [('lit', out)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            l = self.resolve(node.left, depth + 1, seen, scope)
            r = self.resolve(node.right, depth + 1, seen, scope)
            if isinstance(node.op, ast.Add) and len(l) == 1 and len(r) == 1 and l[0][0] == 'lit' and r[0][0] == 'lit':
                return [('lit', l[0][1] + r[0][1])]
            return [('dyn',)]
        if isinstance(node, (ast.Name, ast.Attribute)):
            if isinstance(node, ast.Attribute) and node.attr in ('text', 'content') and isinstance(node.value, (ast.Call, ast.Name)):
                return [('ext', 'net')]
            key = node.id if isinstance(node, ast.Name) else dotted(node)
            if key is None:
                return [('unknown',)]
            if key in ('os.environ', 'environ'):
                return [('ext', 'env')]
            if key in seen:
                return [('unknown',)]
            res = []
            for (s, v) in self._lookup(key, scope, isinstance(node, ast.Name))[:6]:
                res.extend(self.resolve(v, depth + 1, seen | {key}, s))
            if isinstance(node, ast.Name):
                sc = scope
                while sc is not None:
                    ps = self.params.get(id(sc), {})
                    if key in ps:
                        got = False
                        for d in ps[key]:
                            if d is not None:
                                r = self.resolve(d, depth + 1, seen | {key}, self.parent_scope.get(id(sc)))
                                if any(x[0] == 'lit' for x in r):
                                    res.extend(r)
                                    got = True
                        if not got:
                            res.append(('param',))
                        break
                    sc = self.parent_scope.get(id(sc))
            if not res and isinstance(node, ast.Name) and key in self.imported_names:
                return [('ext', 'import')]
            return res or [('unknown',)]
        if isinstance(node, ast.Subscript):
            d = dotted(node.value) or ''
            if 'environ' in d:
                return [('ext', 'env')]
            if d.endswith('secrets') or d.endswith('userdata') or d.endswith('argv'):
                return [('ext', 'config' if 'argv' not in d else 'argv')]
            return [('ext', 'lookup')]
        if isinstance(node, ast.Call):
            q, tail = self.qual(node.func)
            if q in EXT_CALLS or tail in ('getenv', 'getpass'):
                kind = EXT_CALLS.get(q, 'env' if tail == 'getenv' else 'prompt')
                res = [('ext', kind)]
                if kind == 'env' and len(node.args) >= 2:
                    r = self.resolve(node.args[1], depth + 1, seen, scope)
                    res.extend(x for x in r if x[0] == 'lit')
                return res
            if q and (q.startswith('os.environ') or q.startswith('environ')):
                res = [('ext', 'env')]
                if len(node.args) >= 2:
                    res.extend(x for x in self.resolve(node.args[1], depth + 1, seen, scope) if x[0] == 'lit')
                return res
            if tail in ('strip', 'rstrip', 'lstrip', 'lower', 'upper', 'encode', 'decode') and isinstance(node.func, ast.Attribute):
                return self.resolve(node.func.value, depth + 1, seen, scope)
            if tail == 'str' and node.args:
                return self.resolve(node.args[0], depth + 1, seen, scope)
            if tail == 'join' and isinstance(node.func, ast.Attribute) and len(node.args) == 1 \
                    and isinstance(node.args[0], (ast.List, ast.Tuple)):
                sep = self.resolve(node.func.value, depth + 1, seen, scope)
                parts = [self.resolve(e, depth + 1, seen, scope) for e in node.args[0].elts]
                if len(sep) == 1 and sep[0][0] == 'lit' and all(len(x) == 1 and x[0][0] == 'lit' for x in parts):
                    return [('lit', sep[0][1].join(x[0][1] for x in parts))]
                return [('dyn',)]
            if tail == 'replace' and isinstance(node.func, ast.Attribute) and len(node.args) == 2:
                rs = [self.resolve(x, depth + 1, seen, scope) for x in (node.func.value, node.args[0], node.args[1])]
                if all(len(x) == 1 and x[0][0] == 'lit' for x in rs):
                    return [('lit', rs[0][0][1].replace(rs[1][0][1], rs[2][0][1]))]
                return [('dyn',)]
            if tail in ('format', 'join', 'replace') and isinstance(node.func, ast.Attribute):
                return [('dyn',)]
            if tail in ('read', 'readline', 'readlines', 'read_text'):
                return [('ext', 'file')]
            if tail in ('text', 'json', 'content'):
                return [('ext', 'net')]
            return [('call', tail or '')]
        if isinstance(node, ast.IfExp):
            return self.resolve(node.body, depth + 1, seen, scope) + self.resolve(node.orelse, depth + 1, seen, scope)
        if isinstance(node, ast.BoolOp):
            res = []
            for v in node.values:
                res.extend(self.resolve(v, depth + 1, seen, scope))
            return res
        return [('unknown',)]


def kw(call, names):
    for k in call.keywords:
        if k.arg in names:
            return k.value
    return None


def analyse_file(raw, kind, path):
    """Return (stats dict, list of findings). Findings carry no credential values."""
    src = Source(raw, kind)
    st = dict(parse='ok', is_qiskit=False, lines=src.text.count('\n') + 1, auth=collections.Counter(),
              failed_cells=0, lang=src.lang, n_install=0, apis=collections.Counter(), sites=collections.Counter(),
              chan=collections.Counter())
    F = []
    if kind == 'ipynb' and src.lang not in ('python', '', 'python3', 'ipython'):
        st['parse'] = 'nonpython'
        return st, F, src
    tree, status = src.parse()
    st['parse'] = status
    st['failed_cells'] = src.failed_cells
    base = os.path.basename(path)
    if tree is None:
        st['is_qiskit'] = bool(re.search(r'^\s*(from|import)\s+qiskit', src.text, re.M))
        return st, F, src
    A = Analyzer(tree)
    A.notebook = (kind == 'ipynb')
    st['is_qiskit'] = A.is_qiskit()
    qconfig = base.lower() == 'qconfig.py'
    if not st['is_qiskit'] and not qconfig:
        return st, F, src

    def add(smell, subtype, node_or_line, **d):
        line = node_or_line if isinstance(node_or_line, int) else getattr(node_or_line, 'lineno', 0)
        end = line if isinstance(node_or_line, int) else (getattr(node_or_line, 'end_lineno', None) or line)
        d.setdefault('level', 'smell')
        F.append(dict(smell=smell, subtype=subtype, line=line, end_line=end, cell=src.cell_of_line.get(line), **d))

    # ---- QS1 hard-coded provider credential
    dumps_present = collections.Counter()
    quals = []
    for c, sc in A.calls:
        q, tail = A.qual(c.func)
        quals.append((c, q, tail, sc))
        for fam, names in DUMPS.items():
            if q in names or (fam == 'pickle' and tail == 'to_pickle'):
                dumps_present[fam] += 1
    for c, q, tail, sc in quals:
        gen = api_generation(q, tail)
        if tail in IMPLICIT_AUTH:
            st['auth']['saved'] += 1
            st['sites'][gen + '|' + tail + '|saved'] += 1
        if tail in CRED_SINKS:
            kws, pos, provider = CRED_SINKS[tail]
            arg = kw(c, kws)
            form = 'kw'
            if arg is None and pos is not None and len(c.args) > pos and not any(isinstance(a, ast.Starred) for a in c.args):
                arg = c.args[pos]
                form = 'pos'
            st['apis'][tail] += 1
            res = A.resolve(arg, scope=sc) if arg is not None else []
            lits = [(classify_secret(v[1]), v[1]) for v in res if v[0] == 'lit']
            plaus = [x for x in lits if x[0] in PLAUSIBLE]
            cat = None
            if arg is None:
                if tail in ('QiskitRuntimeService', 'IBMProvider') and not any(k.arg is None for k in c.keywords):
                    cat = 'saved'
                else:
                    st['sites'][gen + '|' + tail + '|none'] += 1
            elif plaus:
                cls, val = plaus[0]
                cat = 'hardcoded'
                want = tag(val.strip())
                lit_lines = sorted({n.lineno for n in ast.walk(tree) if isinstance(n, ast.Constant)
                                    and isinstance(n.value, str) and len(n.value.strip()) == len(val.strip())
                                    and tag(n.value.strip()) == want})
                add('QS1', cls, c, api=tail, gen=gen, provider=provider, form=form, length=len(val.strip()), tag=want,
                    direct=isinstance(arg, ast.Constant), lit_lines=lit_lines)
            elif any(v[0] == 'ext' for v in res):
                kinds = sorted({v[1] for v in res if v[0] == 'ext'})
                cat = 'external:' + kinds[0]
            elif lits:
                cat = 'placeholder'
            elif any(v[0] == 'param' for v in res):
                cat = 'param'
            else:
                cat = 'unknown'
            if cat:
                st['auth'][cat] += 1
                st['sites'][gen + '|' + tail + '|' + cat] += 1
            if tail == 'QiskitRuntimeService' or (tail == 'save_account' and gen == 'runtime'):
                ch = kw(c, ('channel',))
                if ch is None and tail == 'QiskitRuntimeService' and c.args and not isinstance(c.args[0], ast.Starred):
                    ch = c.args[0]
                chv = [r[1] for r in A.resolve(ch, scope=sc) if r[0] == 'lit'] if ch is not None else []
                chname = (chv[0] if chv and chv[0] in ('ibm_quantum', 'ibm_cloud', 'ibm_quantum_platform', 'local')
                          else ('other' if ch is not None else 'default'))
                st['apis']['channel:' + chname] += 1
                st['chan'][chname + '|' + (cat or 'none')] += 1
        # ---- QS5 weakened transport security
        if tail in CRED_SINKS or q in HTTP_CALLS:
            v = kw(c, ('verify',))
            sub = 'provider' if tail in CRED_SINKS else 'http'
            if isinstance(v, ast.Constant) and v.value is False:
                add('QS5', sub + ':verify_false', c, api=tail)
            if tail in CRED_SINKS:
                u = kw(c, ('url',))
                if u is not None:
                    for r in A.resolve(u, scope=sc):
                        if r[0] == 'lit' and r[1].lower().startswith('http://') and not re.match(r'http://(localhost|127\.|0\.0\.0\.0|\[::1\])', r[1].lower()):
                            add('QS5', 'provider:cleartext_url', c, api=tail)
                            break
                p = kw(c, ('proxies',))
                if p is not None:
                    for n in ast.walk(p):
                        if isinstance(n, ast.Constant) and isinstance(n.value, str):
                            pm = re.search(r'://[^/\s:@]+:([^/\s:@]+)@', n.value)
                            if pm and len(pm.group(1)) >= 4 and not PLACEHOLDER_RE.search(pm.group(1)):
                                add('QS1', 'proxy_password', c, api=tail, gen=gen, provider=provider, form='proxy',
                                    length=len(pm.group(1)), tag=tag(pm.group(1)), direct=True, lit_lines=[n.lineno])
                                break
        # ---- QS3 unsafe deserialisation
        fam = DESER.get(q)
        if fam is None and tail == 'load' and q and (q.endswith('qpy.load') or q.endswith('qpy_serialization.load')):
            fam = 'qpy'
        if fam == 'numpy':
            v = kw(c, ('allow_pickle',))
            if not (isinstance(v, ast.Constant) and v.value is True):
                fam = None
        if fam == 'torch':
            v = kw(c, ('weights_only',))
            if isinstance(v, ast.Constant) and v.value is True:
                fam = None
        if fam == 'yaml':
            v = kw(c, ('Loader',))
            if v is None and len(c.args) >= 2:
                v = c.args[1]
            vd = dotted(v) if v is not None else ''
            if q == 'yaml.load' and vd and 'Safe' in vd:
                fam = None
            if 'yaml' in A.assign:      # a loader object bound to the name (ruamel.yaml), not the PyYAML module
                fam = None
        if fam:
            st['apis']['deser:' + fam] += 1
            darg = c.args[0] if c.args and not isinstance(c.args[0], ast.Starred) else kw(c, DATA_KW)
            labels = A.origin(darg, sc) if darg is not None else {'unresolved'}
            org = origin_category(labels)
            add('QS3', fam, c, api=q, roundtrip=dumps_present[fam] > 0, origin=org, origin_labels=sorted(labels),
                level='smell' if org in ('caller', 'remote') else 'indicator')
        # JSON decoding with qiskit-ibm-runtime's RuntimeDecoder reaches qpy.load for embedded circuits.
        # Counted for the discussion of indirect sinks; not reported as a smell instance.
        if q in ('json.load', 'json.loads'):
            dec = kw(c, ('cls',))
            if dec is not None and (dotted(dec) or '').rsplit('.', 1)[-1] == 'RuntimeDecoder':
                st['apis']['indirect:runtime_decoder'] += 1
        # ---- QS4 dynamically assembled OpenQASM
        qs = None
        if tail == 'from_qasm_str' or q in QASM_SINKS or (tail == 'loads' and q and re.search(r'qasm[23]\.loads$', q)):
            qs = c
        if qs is not None:
            arg = c.args[0] if c.args and not isinstance(c.args[0], ast.Starred) else kw(c, ('qasm_str', 'string', 'program', 'qasm'))
            st['apis']['qasm_parse'] += 1
            if arg is not None:
                res = A.resolve(arg, scope=sc)
                kinds = {r[0] for r in res}
                ext = {r[1] for r in res if r[0] == 'ext'}
                calls = {r[1] for r in res if r[0] == 'call'}
                if 'dyn' in kinds:
                    add('QS4', 'formatted', c, api=tail)
                elif ext & {'net', 'prompt', 'argv'}:
                    add('QS4', 'external:' + sorted(ext & {'net', 'prompt', 'argv'})[0], c, api=tail)
                elif 'param' in kinds:
                    st['apis']['qasm_param'] += 1
                elif ext & {'file'}:
                    st['apis']['qasm_file'] += 1
                elif calls and calls <= QASM_ROUNDTRIP:
                    st['apis']['qasm_roundtrip'] += 1
                elif kinds == {'lit'}:
                    st['apis']['qasm_literal'] += 1
                else:
                    st['apis']['qasm_other'] += 1
        # ---- QS6 installs issued through os.system / subprocess / get_ipython
        if tail in ('system', 'run', 'call', 'check_call', 'check_output', 'Popen', 'getoutput', 'run_line_magic', 'run_cell_magic', 'getstatusoutput'):
            strs = [n.value for a in c.args for n in ast.walk(a) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            joined = ' '.join(strs)
            m = INSTALL_IN_STR.search(joined) if 'install' in joined else None
            if m and re.search(r'\bpip[\d.]*\b', joined):
                src.magics.append((c.lineno, '!pip install ' + m.group(1)))

    # Qconfig.py convention of early IBM Q Experience tutorials: APItoken = "<token>"
    for name in ('APItoken', 'API_TOKEN', 'IBMQ_TOKEN', 'IBM_QUANTUM_TOKEN', 'QISKIT_IBM_TOKEN', 'IBM_TOKEN', 'IBMQ_API_TOKEN'):
        if name in A.assign and (qconfig or st['is_qiskit']):
            already = {f['tag'] for f in F if f['smell'] == 'QS1'}
            for vs, v in A.assign[name]:
                for r in A.resolve(v, scope=vs):
                    if r[0] == 'lit' and classify_secret(r[1]) in PLAUSIBLE and tag(r[1].strip()) not in already:
                        add('QS1', classify_secret(r[1]), v, api='assign:' + name, provider='ibm', form='assign',
                            length=len(r[1].strip()), tag=tag(r[1].strip()), direct=True, lit_lines=[v.lineno])
                        already.add(tag(r[1].strip()))

    # ---- QS1, lexical: a credential-format literal that reaches no sink (comment, magic, plain assignment,
    #      argument of a wrapper) on a line that names a credential
    covered = set()
    for f in F:
        if f['smell'] == 'QS1':
            covered.update(range(f['line'], f['end_line'] + 1))
            covered.update(f.get('lit_lines') or [])
    seen_tags = {f['tag'] for f in F if f['smell'] == 'QS1'}
    for i, line in enumerate(src.raw_lines, 1):
        if i in covered or len(line) < 44:
            continue
        cands = [(m.group(0), 'ibm_legacy') for m in LEX_HEX.finditer(line)]
        if LEX_CTX_STRICT.search(line):
            cands += [(m.group(0), 'ibm_cloud') for m in LEX_44.finditer(line)]
        for v, want in cands:
            if classify_secret(v) != want:
                continue
            rest = line.replace(v, '')
            if not (LEX_CTX.search(rest) if want == 'ibm_legacy' else LEX_CTX_STRICT.search(rest)):
                continue
            t = tag(v)
            stripped = line.lstrip()
            place = ('comment' if stripped.startswith('#') else 'magic' if stripped.startswith(('%', '!'))
                     else 'assignment' if LEX_ASSIGN.match(line) else 'argument')
            add('QS1', want, i, api='lexical:' + place, gen=None, provider='ibm', form='lexical', length=len(v), tag=t,
                direct=True, lit_lines=[i], repeat=t in seen_tags)
            seen_tags.add(t)
            break

    # ---- QS2 credential exposed in notebook output
    for ci, text in src.outputs:
        done = set()
        for m in OUT_TOKEN_CTX.finditer(text):
            v = m.group(1)
            cls = classify_secret(v)
            if cls in PLAUSIBLE and tag(v) not in done:
                done.add(tag(v))
                add('QS2', cls, src.cell_ranges[ci][0] if ci < len(src.cell_ranges) else 0, api='output', length=len(v), tag=tag(v), context=True)
        for m in OUT_BARE128.finditer(text):
            v = m.group(0)
            if tag(v) not in done and classify_secret(v) == 'ibm_legacy':
                done.add(tag(v))
                add('QS2', 'bare128', src.cell_ranges[ci][0] if ci < len(src.cell_ranges) else 0, api='output', length=128, tag=tag(v), context=False)

    # ---- QS6 unpinned SDK install at run time
    seen_lines = set()
    for line, text in src.magics:
        m = INSTALL_RE.match(text)
        if not m or line in seen_lines:
            continue
        seen_lines.add(line)
        reqs, flags = parse_install(m.group(1))
        qreqs = [r for r in reqs if qiskit_family(r[0])]
        if not qreqs:
            continue
        st['n_install'] += 1
        loose = [r for r in qreqs if r[1] in ('unpinned', 'range', 'vcs_url')]
        exact = [r for r in qreqs if r[1] == 'exact']
        if loose:
            sub = 'vcs_url' if any(r[1] == 'vcs_url' for r in loose) else ('unpinned' if any(r[1] == 'unpinned' for r in loose) else 'range')
            add('QS6', sub, line, api='pip', pkgs=sorted({r[0].lower().replace('_', '-') for r in loose})[:6],
                upgrade=('-U' in flags or '--upgrade' in flags), level='indicator')
        for r in exact:
            name = r[0].lower().replace('_', '-')
            if name not in ('qiskit', 'qiskit-terra'):
                continue
            st['apis']['install_pin_sdk'] += 1
            hits = advisories.applicable(name, r[2])
            if hits:
                add('QS6', 'advisory_pin', line, api='pip', pkgs=[name], version=r[2],
                    advisories=[b['cve'] for b in hits], first_published=min(b['published'] for b in hits),
                    code_execution=advisories.code_execution(name, r[2]))
            else:
                st['apis']['install_pin_sdk_clear'] += 1
        if exact and not loose:
            st['apis']['install_exact'] += 1
    return st, F, src


def main():
    root, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    os.makedirs(os.path.join(out, 'synth'), exist_ok=True)
    man = {}
    for l in open(os.path.join(root, 'manifest.jsonl')):
        d = json.loads(l)
        man[d['repo_id']] = d
    idx = [json.loads(l) for l in open(os.path.join(root, 'files.jsonl'))]
    cache = {}
    nf = 0
    with open(os.path.join(out, 'files.jsonl'), 'w') as fs, open(os.path.join(out, 'findings.jsonl'), 'w') as ff:
        for r in idx:
            if r['kind'] == 'manifest':
                continue
            stratum = man[r['repo_id']]['stratum']
            key = (r['blob'], r['kind'], os.path.basename(r['path']).lower() == 'qconfig.py')
            if key not in cache:
                try:
                    raw = open(os.path.join(root, r['store']), encoding='utf-8', errors='replace').read()
                    st, F, src = analyse_file(raw, r['kind'], r['path'])
                except RecursionError:
                    st, F, src = dict(parse='fail', is_qiskit=False, lines=0, auth={}, failed_cells=0, lang='', n_install=0, apis={}, sites={}, chan={}), [], None
                if src is not None and (st['is_qiskit'] or F):
                    sp = os.path.join(out, 'synth', r['blob'] + '.py')
                    if not os.path.exists(sp):
                        with open(sp, 'w', encoding='utf-8', errors='replace') as fh:
                            fh.write(src.text)
                    if src.outputs and any(f['smell'] == 'QS2' for f in F):
                        with open(os.path.join(out, 'synth', r['blob'] + '.out.txt'), 'w', encoding='utf-8', errors='replace') as fh:
                            fh.write('\n'.join(t for _, t in src.outputs))
                cache[key] = (st, F)
            st, F = cache[key]
            role = role_of(r['path'], r['kind'])
            fs.write(json.dumps(dict(repo_id=r['repo_id'], stratum=stratum, path=r['path'], kind=r['kind'], blob=r['blob'], role=role,
                                     parse=st['parse'], is_qiskit=st['is_qiskit'], lines=st['lines'], auth=dict(st['auth']),
                                     apis=dict(st['apis']), sites=dict(st.get('sites', {})), chan=dict(st.get('chan', {})),
                                     n_install=st['n_install'],
                                     failed_cells=st['failed_cells'])) + '\n')
            for f in F:
                nf += 1
                ff.write(json.dumps(dict(id=nf, repo_id=r['repo_id'], stratum=stratum, path=r['path'], kind=r['kind'], blob=r['blob'], role=role, **f)) + '\n')
    json.dump(dict(detector_version=DETECTOR_VERSION, bulletin_list_date=advisories.LIST_DATE,
                   bulletins=[b['cve'] for b in advisories.BULLETINS]), open(os.path.join(out, 'detector.json'), 'w'))
    print('detector', DETECTOR_VERSION, '| files analysed:', len(idx), '| findings:', nf)


if __name__ == '__main__':
    main()
