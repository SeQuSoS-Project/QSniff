#!/usr/bin/env python3
"""Count committed account files at the analysed commits.

A provider credential can also reach a repository in a file that is not a program: the saved-account files of
the Qiskit clients (qiskit-ibm.json, qiskitrc) and dotenv files. For every reachable repository this script
fetches the tree of the analysed commit (no blobs), selects files with such names, fetches only those blobs and
records for each file whether it holds a string in a provider-credential format. No value is stored or printed:
the output has one line per file with the repository, the path, the kind of file and counts per format.

Usage: account_files.py CORPUS_DIR OUT_JSONL [--tmp DIR] [--workers N]
"""
import argparse, json, os, re, shutil, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect  # noqa: E402  (classify_secret)

ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_LFS_SKIP_SMUDGE='1', GIT_ASKPASS='/bin/true', GCM_INTERACTIVE='never')
EXCLUDE_SEG = {'site-packages', 'dist-packages', 'node_modules', '.venv', 'venv', '__pycache__', '.tox', '.eggs', '.git'}
TEMPLATE = re.compile(r'(example|sample|template|dist|default|test)', re.I)
MAX_BYTES = 300_000
lock = threading.Lock()


def kind_of(path):
    base = path.rsplit('/', 1)[-1]
    low = base.lower()
    if low == 'qiskit-ibm.json':
        return 'qiskit-ibm.json'
    if low in ('qiskitrc', '.qiskitrc'):
        return 'qiskitrc'
    if low == '.env' or low.startswith('.env.') or low.endswith('.env'):
        return 'dotenv'
    return None


def run(cmd, cwd=None, timeout=180, inp=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=ENV, input=inp, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, b'', b'timeout'


CRED_KEY = re.compile(r'(token|api[_-]?key|apikey|secret|password)', re.I)
QUANTUM_KEY = re.compile(r'(qiskit|ibm|iqp|qxt|ionq|braket|quantum|qbraid|iqm|aqt|quantinuum|pasqal|rigetti|dwave|d-wave)', re.I)


def scan(kind, text):
    """Counts per credential class; values never leave this function."""
    out = dict(ibm_legacy=0, ibm_cloud=0, other_secret=0, placeholder=0, empty=0, quantum_vars=0, lines=0)
    values = []
    if kind == 'qiskit-ibm.json':
        try:
            d = json.loads(text)
        except Exception:
            d = {}
        stack = [d]
        while stack:
            x = stack.pop()
            if isinstance(x, dict):
                for k, v in x.items():
                    if isinstance(v, str) and CRED_KEY.search(str(k)):
                        values.append(('quantum', v))
                    else:
                        stack.append(v)
            elif isinstance(x, list):
                stack.extend(x)
    else:
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith(('#', ';', '[')):
                continue
            m = re.match(r'^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*(.*)$', s)
            if not m:
                continue
            out['lines'] += 1
            name, val = m.group(1), m.group(2).strip().strip('\'"')
            if kind == 'qiskitrc':
                if CRED_KEY.search(name):
                    values.append(('quantum', val))
            elif CRED_KEY.search(name):
                values.append(('quantum' if QUANTUM_KEY.search(name) else 'other', val))
            elif detect.classify_secret(val) in ('ibm_legacy', 'ibm_cloud'):
                values.append(('other', val))
    for scope, v in values:
        cls = detect.classify_secret(v) if v else 'empty'
        if cls not in out:
            cls = 'placeholder'
        if scope == 'other' and cls == 'other_secret':
            continue                      # a secret of some other service: outside the scope of the study
        out[cls] += 1
        out['quantum_vars'] += scope == 'quantum'
    return out


def work(m, tmp):
    repo, sha = m['repo_id'], m['head']
    wd = os.path.join(tmp, repo.replace('/', '__'))
    shutil.rmtree(wd, ignore_errors=True)
    res = dict(repo_id=repo, stratum=m['stratum'], status='ok', files=[])
    try:
        os.makedirs(wd)
        run(['git', 'init', '-q'], cwd=wd)
        run(['git', 'remote', 'add', 'origin', f'https://github.com/{repo}'], cwd=wd)
        rc, so, se = run(['git', 'fetch', '-q', '--depth', '1', '--filter=blob:none', 'origin', sha], cwd=wd, timeout=240)
        if rc != 0:
            res['status'] = 'fetch_error'
            res['error'] = se.decode('utf-8', 'replace').strip().replace('\n', ' ')[-120:]
            return res
        rc, so, se = run(['git', 'ls-tree', '-r', '-z', sha], cwd=wd, timeout=120)
        cand = []
        n = 0
        for item in so.split(b'\0'):
            if not item:
                continue
            meta, path = item.split(b'\t', 1)
            mode, typ, blob = meta.decode().split()
            if typ != 'blob' or mode == '120000':
                continue
            n += 1
            p = path.decode('utf-8', 'replace')
            if set(p.split('/')) & EXCLUDE_SEG:
                continue
            k = kind_of(p)
            if k:
                cand.append((blob, p, k))
        res['n_tree'] = n
        if not cand:
            return res
        shas = sorted({b for b, _, _ in cand})
        run(['git', '-c', 'fetch.negotiationAlgorithm=noop', 'fetch', '-q', '--no-tags', '--depth', '1', 'origin'] + shas,
            cwd=wd, timeout=300)
        p = subprocess.run(['git', 'cat-file', '--batch'], cwd=wd, env=dict(ENV, GIT_NO_LAZY_FETCH='1'),
                           input=('\n'.join(shas) + '\n').encode(), capture_output=True, timeout=300)
        buf, pos, data = p.stdout, 0, {}
        while pos < len(buf):
            nl = buf.index(b'\n', pos)
            head = buf[pos:nl].decode().split()
            pos = nl + 1
            if len(head) == 2 and head[1] == 'missing':
                continue
            size = int(head[2])
            data[head[0]] = buf[pos:pos + size]
            pos += size + 1
        for blob, path, kind in cand:
            raw = data.get(blob)
            rec = dict(path=path, kind=kind, template=bool(TEMPLATE.search(path.rsplit('/', 1)[-1])),
                       fetched=raw is not None, size=len(raw) if raw is not None else None)
            if raw is not None and len(raw) <= MAX_BYTES:
                rec.update(scan(kind, raw.decode('utf-8', 'replace')))
            res['files'].append(rec)
        return res
    except Exception as e:                # noqa
        res['status'] = 'exception'
        res['error'] = repr(e)[:160]
        return res
    finally:
        shutil.rmtree(wd, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus')
    ap.add_argument('out')
    ap.add_argument('--tmp', default=os.path.join(os.getcwd(), 'tmp_acct'))
    ap.add_argument('--workers', type=int, default=6)
    a = ap.parse_args()
    os.makedirs(a.tmp, exist_ok=True)
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(l)['repo_id'] for l in open(a.out)}
    todo = [m for m in map(json.loads, open(os.path.join(a.corpus, 'manifest.jsonl')))
            if m['status'] == 'ok' and m.get('head') and m['repo_id'] not in done]
    print(len(todo), 'repositories', flush=True)
    t0 = time.time()
    n = 0
    with ThreadPoolExecutor(a.workers) as ex:
        for res in ex.map(lambda m: work(m, a.tmp), todo):
            with lock:
                with open(a.out, 'a') as fh:
                    fh.write(json.dumps(res) + '\n')
            n += 1
            if n % 100 == 0:
                print(n, f'{time.time() - t0:.0f}s', flush=True)
    print('finished', n, f'{time.time() - t0:.0f}s', flush=True)


if __name__ == '__main__':
    main()
