"""Unit tests for the smell detector. All credentials below are generated at run time and are fake."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
from detect import analyse_file, classify_secret

LEGACY = hashlib.sha512(b'not a real token').hexdigest()            # 128 hex characters
CLOUD = hashlib.sha256(b'not a real key').hexdigest()[:22] + 'Qz-7_Xk9Lm2Np4Rs6Tv8Wy'  # 44 characters


def smells(code, kind='py', path='x.py'):
    st, F, _ = analyse_file(code, kind, path)
    return st, sorted((f['smell'], f['subtype']) for f in F)


def test_classification():
    assert classify_secret(LEGACY) == 'ibm_legacy'
    assert classify_secret(CLOUD) == 'ibm_cloud'
    for p in ['MY_API_TOKEN', 'YOUR_IBM_QUANTUM_TOKEN_GOES_HERE_PLEASE_REPLACE_', '<token>', '', 'x' * 128, 'abc']:
        assert classify_secret(p) in ('placeholder', 'empty'), p


def test_qs1_direct_and_via_variable():
    st, s = smells(f"from qiskit import IBMQ\nIBMQ.save_account('{LEGACY}')\n")
    assert s == [('QS1', 'ibm_legacy')]
    st, s = smells(f"from qiskit_ibm_runtime import QiskitRuntimeService\nTOKEN = '{CLOUD}'\nsvc = QiskitRuntimeService(channel='ibm_cloud', token=TOKEN)\n")
    assert s == [('QS1', 'ibm_cloud')]
    st, s = smells(f"from qiskit_ibm_runtime import QiskitRuntimeService\nsvc = QiskitRuntimeService('ibm_quantum', '{LEGACY}')\n")
    assert s == [('QS1', 'ibm_legacy')]


def test_qs1_negatives():
    for code in ["from qiskit import IBMQ\nIBMQ.save_account('MY_API_TOKEN')\n",
                 "import os\nfrom qiskit import IBMQ\nIBMQ.enable_account(os.environ['IBMQ_TOKEN'])\n",
                 "import os\nfrom qiskit_ibm_runtime import QiskitRuntimeService\ns = QiskitRuntimeService(token=os.getenv('T'))\n",
                 "from getpass import getpass\nfrom qiskit import IBMQ\nIBMQ.save_account(getpass())\n",
                 "from qiskit_ibm_runtime import QiskitRuntimeService\ns = QiskitRuntimeService()\n",
                 "from qiskit import IBMQ\ndef f(token):\n    IBMQ.enable_account(token)\n"]:
        st, s = smells(code)
        assert s == [], (code, s)
    st, _ = smells("from qiskit_ibm_runtime import QiskitRuntimeService\ns = QiskitRuntimeService()\n")
    assert st['auth']['saved'] == 1
    st, _ = smells("import os\nfrom qiskit import IBMQ\nIBMQ.enable_account(os.environ['IBMQ_TOKEN'])\n")
    assert st['auth']['external:env'] == 1


def test_qs1_default_in_getenv_and_param_default():
    st, s = smells(f"import os\nfrom qiskit import IBMQ\nIBMQ.enable_account(os.getenv('T', '{LEGACY}'))\n")
    assert s == [('QS1', 'ibm_legacy')]
    st, s = smells(f"from qiskit import IBMQ\ndef go(token='{LEGACY}'):\n    IBMQ.enable_account(token)\n")
    assert s == [('QS1', 'ibm_legacy')]


def test_qs1_not_in_non_qiskit_file():
    st, s = smells(f"class A:\n    def save_account(self, t): pass\nA().save_account('{LEGACY}')\n")
    assert s == []


def test_qs2_notebook_output():
    nb = dict(slim=1, lang='python', cells=[dict(src="from qiskit_ibm_runtime import QiskitRuntimeService\nQiskitRuntimeService().active_account()", out="{'channel': 'ibm_quantum', 'token': '%s', 'url': 'https://x'}" % LEGACY)])
    st, s = smells(json.dumps(nb), 'ipynb', 'a.ipynb')
    assert s == [('QS2', 'ibm_legacy')]


def test_qs3():
    st, s = smells("import pickle\nfrom qiskit import qpy, QuantumCircuit\nqc = qpy.load(open('c.qpy','rb'))\nr = pickle.load(open('r.pkl','rb'))\n")
    assert s == [('QS3', 'pickle'), ('QS3', 'qpy')]
    st, s = smells("import numpy as np, qiskit\na = np.load('x.npy')\nb = np.load('y.npy', allow_pickle=True)\n")
    assert s == [('QS3', 'numpy')]
    st, s = smells("import yaml, qiskit\na = yaml.load(open('c.yml'), Loader=yaml.SafeLoader)\n")
    assert s == []


def test_qs4():
    st, s = smells("from qiskit import QuantumCircuit\ndef build(n):\n    return QuantumCircuit.from_qasm_str(f'OPENQASM 2.0; qreg q[{n}];')\n")
    assert s == [('QS4', 'formatted')]
    st, s = smells("from qiskit import QuantumCircuit\nqc = QuantumCircuit.from_qasm_str('OPENQASM 2.0; qreg q[2];')\n")
    assert s == []
    st, s = smells("from qiskit import QuantumCircuit, qasm2\nimport requests\nqc = qasm2.loads(requests.get('http://x').text)\n")
    assert s == [('QS4', 'external:net')]
    st, s = smells("from qiskit import QuantumCircuit\nqc2 = QuantumCircuit.from_qasm_str(qc.qasm())\n")
    assert s == []


def test_qs5():
    st, s = smells("from qiskit_ibm_runtime import QiskitRuntimeService\ns = QiskitRuntimeService(verify=False)\n")
    assert s == [('QS5', 'provider:verify_false')]


def test_qs6_notebook_magic():
    nb = dict(slim=1, lang='python', cells=[dict(src="!pip install qiskit qiskit-aer==0.13.0\nimport qiskit", out=''),
                                             dict(src="%pip install -q 'qiskit[visualization]==1.2.4' pylatexenc\nimport qiskit", out=''),
                                             dict(src="!pip install numpy\nimport qiskit", out='')])
    st, s = smells(json.dumps(nb), 'ipynb', 'a.ipynb')
    assert s == [('QS6', 'advisory_pin'), ('QS6', 'unpinned')], s
    assert st['n_install'] == 2


def test_no_values_in_findings():
    st, F, _ = analyse_file(f"from qiskit import IBMQ\nIBMQ.save_account('{LEGACY}')\n", 'py', 'x.py')
    assert LEGACY not in json.dumps(F)


def test_scope_aware_resolution():
    # two test methods reuse a variable name; only the one that formats the program is flagged
    code = ("import qiskit.qasm2\n"
            "def test_a():\n    program = 'OPENQASM 2.0; qreg q[1];'\n    qiskit.qasm2.loads(program)\n"
            "def test_b(op):\n    program = f'qreg q[1]; U({op}1.0, 0, 0) q[0];'\n    qiskit.qasm2.loads(program)\n")
    st, F, _ = analyse_file(code, 'py', 'x.py')
    assert [(f['smell'], f['line']) for f in F] == [('QS4', 7)]
    # a module-level token is visible inside a function; a parameter of the same name hides it
    st, s = smells(f"from qiskit import IBMQ\nTOKEN = '{LEGACY}'\ndef login():\n    IBMQ.save_account(TOKEN)\n")
    assert s == [('QS1', 'ibm_legacy')]
    st, F, _ = analyse_file(f"from qiskit import IBMQ\nTOKEN = '{LEGACY}'\ndef login(TOKEN):\n    IBMQ.save_account(TOKEN)\n", 'py', 'x.py')
    # the sink is not reached (the parameter hides the module-level name); the assignment itself is reported
    assert [(f['smell'], f['api']) for f in F] == [('QS1', 'lexical:assignment')]
    # a token assigned in one function and used in another is still found (file-wide fallback)
    st, s = smells(f"from qiskit import IBMQ\ndef a():\n    global T\n    T = '{LEGACY}'\ndef b():\n    IBMQ.save_account(T)\n")
    assert s == [('QS1', 'ibm_legacy')]


def test_qs4_constant_joins_are_not_flagged():
    code = ("from qiskit import QuantumCircuit\n"
            "qc = QuantumCircuit.from_qasm_str('\\n'.join(['OPENQASM 2.0;', 'qreg q[1];']))\n"
            "def g(circ):\n    return QuantumCircuit.from_qasm_str(circ.replace('include \"a.inc\";', ''))\n")
    st, F, _ = analyse_file(code, 'py', 'x.py')
    assert [(f['smell'], f['line']) for f in F] == [('QS4', 4)]
    code = ("from qiskit import QuantumCircuit\n"
            "s = '\\n'.join(['OPENQASM 2.0;', 'qreg q[1];']) + '\\n'\n"
            "qc = QuantumCircuit.from_qasm_str(s)\n"
            "def h(n):\n    return QuantumCircuit.from_qasm_str('qreg q[{}];'.format(n))\n")
    st, F, _ = analyse_file(code, 'py', 'x.py')
    assert [(f['smell'], f['line']) for f in F] == [('QS4', 5)]


def nb(cells):
    return json.dumps({'slim': 1, 'lang': 'python', 'cells': [{'src': c, 'out': o} for c, o in cells]})


def test_qs1_lexical_fallback():
    # commented-out call, wrapper argument, plain assignment, IPython magic: all name a credential on the line
    code = ("import qiskit\n"
            f"# IBMQ.save_account('{LEGACY}')\n"
            f"proc = Wrapper(ibm_quantum_token='{LEGACY[::-1]}')\n"
            f"Token = '{LEGACY.upper()}'\n")
    st, F, _ = analyse_file(code, 'py', 'x.py')
    assert [(f['smell'], f['api'], f['line']) for f in F] == [('QS1', 'lexical:comment', 2), ('QS1', 'lexical:argument', 3),
                                                              ('QS1', 'lexical:assignment', 4)]
    st, F, _ = analyse_file(nb([("import qiskit", ""), (f"%env QXToken={LEGACY}", "")]), 'ipynb', 'x.ipynb')
    assert [(f['smell'], f['api']) for f in F] == [('QS1', 'lexical:magic')]
    # a digest of the same shape on a line that names no credential is not reported
    st, F, _ = analyse_file(f"import qiskit\nexpected_sha512 = '{LEGACY}'\n", 'py', 'x.py')
    assert F == []
    # the current key format needs a credential word on the line
    st, F, _ = analyse_file(f"import qiskit\napi_key = '{CLOUD}'\nblob = '{CLOUD}'\n", 'py', 'x.py')
    assert [(f['subtype'], f['api'], f['line']) for f in F] == [('ibm_cloud', 'lexical:assignment', 2)]
    # a literal already reported at a sink is not reported twice
    st, F, _ = analyse_file(f"from qiskit import IBMQ\ntoken = '{LEGACY}'\nIBMQ.save_account(token)\n", 'py', 'x.py')
    assert [(f['smell'], f['api']) for f in F] == [('QS1', 'save_account')]


def test_proxy_password_is_a_credential():
    code = ("from qiskit_ibm_runtime import QiskitRuntimeService\n"
            "s = QiskitRuntimeService(proxies={'urls': {'https': 'http://alice:S3cr3tPazzw0rd@proxy.corp:8080'}})\n")
    st, s = smells(code)
    assert s == [('QS1', 'proxy_password')]


def origins(code, kind='py'):
    st, F, _ = analyse_file(code, kind, 'x.py' if kind == 'py' else 'x.ipynb')
    return [(f['subtype'], f['origin'], f['level']) for f in F if f['smell'] == 'QS3']


def test_qs3_origin_of_loader_input():
    head = "import pickle, io, sys, requests, os\nfrom qiskit import qpy\n"
    assert origins(head + "with open('data/c.qpy', 'rb') as f:\n    c = qpy.load(f)\n") == [('qpy', 'literal', 'indicator')]
    assert origins(head + "def load(path):\n    with open(path, 'rb') as f:\n        return qpy.load(f)\n") == [('qpy', 'caller', 'smell')]
    assert origins(head + "c = pickle.load(open(sys.argv[1], 'rb'))\n") == [('pickle', 'caller', 'smell')]
    assert origins(head + "c = pickle.loads(requests.get(url).content)\n") == [('pickle', 'remote', 'smell')]
    assert origins(head + "buf = io.BytesIO()\nqpy.dump(c, buf)\nbuf.seek(0)\nd = qpy.load(buf)\n") == [('qpy', 'memory', 'indicator')]
    assert origins(head + "d = pickle.loads(pickle.dumps(obj))\n") == [('pickle', 'memory', 'indicator')]
    assert origins(head + "p = os.path.join(os.path.dirname(__file__), 'r.pkl')\nr = pickle.load(open(p, 'rb'))\n") == [('pickle', 'literal', 'indicator')]
    assert origins(head + "class S:\n    def __init__(self, path):\n        self.path = path\n    def get(self):\n        return pickle.load(open(self.path, 'rb'))\n") == [('pickle', 'caller', 'smell')]
    assert origins(head + "r = pickle.load(get_handle())\n") == [('pickle', 'unresolved', 'indicator')]
    assert origins(head + "c = qpy.load(io.BytesIO(base64.b64decode(payload)))\n") == [('qpy', 'unresolved', 'indicator')]
    assert origins(head + "def run(payload):\n    return qpy.load(io.BytesIO(base64.b64decode(payload)))\n") == [('qpy', 'caller', 'smell')]
    # in a notebook a helper is followed to its call sites; in a module its parameter is caller-supplied
    cell = "import pickle\nimport qiskit\ndef rd(fn):\n    return pickle.load(open(fn, 'rb'))\nx = rd('results.pkl')"
    assert origins(nb([(cell, '')]), 'ipynb') == [('pickle', 'literal', 'indicator')]
    assert origins(cell + "\n") == [('pickle', 'caller', 'smell')]


def test_qs6_levels_and_bulletins():
    def q6(line):
        st, F, _ = analyse_file(nb([(line, ''), ('import qiskit', '')]), 'ipynb', 'x.ipynb')
        return [(f['subtype'], f['level'], f.get('advisories')) for f in F if f['smell'] == 'QS6']
    assert q6('!pip install qiskit') == [('unpinned', 'indicator', None)]
    assert q6('!pip install qiskit==0.32.1') == [('advisory_pin', 'smell', ['CVE-2025-2000'])]
    assert q6('!pip install qiskit==1.2.4') == [('advisory_pin', 'smell', ['CVE-2025-1403', 'CVE-2025-2000', 'CVE-2026-4870'])]
    assert q6('!pip install qiskit==2.5.1') == [('advisory_pin', 'smell', ['CVE-2026-19795', 'CVE-2026-116500', 'CVE-2026-116499'])]
    assert q6('!pip install qiskit==2.6.2') == []
    assert q6('!pip install qiskit==0.20.0') == []          # predates QPY
    assert q6('!pip install qiskit-terra==0.25.0') == [('advisory_pin', 'smell', ['CVE-2025-2000', 'CVE-2026-4870'])]


def test_channel_is_recorded_with_the_way_the_token_is_supplied():
    code = ("import os\nfrom qiskit_ibm_runtime import QiskitRuntimeService\n"
            "a = QiskitRuntimeService(channel='ibm_quantum_platform', token=os.environ['T'])\n"
            "b = QiskitRuntimeService(channel='ibm_cloud')\n")
    st, F, _ = analyse_file(code, 'py', 'x.py')
    assert dict(st['chan']) == {'ibm_quantum_platform|external:env': 1, 'ibm_cloud|saved': 1}


def test_fixes_from_the_first_inspection_round():
    # a lower-case phrase is not a key, whatever its length
    assert classify_secret('ionq-key-goes-in-this-spot') == 'placeholder'
    assert classify_secret('k3Jx9QmT0pLz7WvR2sYb5NcA') == 'other_secret'
    # a ruamel.yaml loader object named `yaml` is not PyYAML's unsafe loader
    code = ("import qiskit\nfrom ruamel.yaml import YAML\nyaml = YAML(typ='safe')\n"
            "with open('c.yml') as f:\n    cfg = yaml.load(f)\n")
    st, s = smells(code)
    assert s == []
    st, s = smells("import qiskit, yaml\nwith open('c.yml') as f:\n    cfg = yaml.load(f)\n")
    assert s == [('QS3', 'yaml')]
