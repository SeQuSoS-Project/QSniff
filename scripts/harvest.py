#!/usr/bin/env python3
"""Harvest Python sources, notebooks and dependency manifests from public GitHub repositories.

For each repository the script makes a shallow, blob-less clone (commit and tree objects only),
lists the tree at HEAD, selects the files of interest, fetches exactly those blobs in one
request and reads them with `git cat-file`. No working tree is ever checked out and nothing
from the repositories is executed.

For forks, only files whose blob does not occur anywhere in the parent's history are kept
("fork-specific" files). Notebooks are stored in a slim form (code-cell sources and textual
outputs only).

Usage: harvest.py --list repos.tsv --out CORPUS_DIR [--parents PARENT_DIR] [--workers N] [--pinned repositories.tsv]
repos.tsv: stratum<TAB>repo_id<TAB>parent_repo_or_empty
With --pinned, the commit recorded for each repository in an earlier run is analysed instead of the head of
the default branch (columns: list, repository, parent, status, commit, commit_date).
"""
import argparse, json, os, re, shutil, subprocess, sys, time, threading
from concurrent.futures import ThreadPoolExecutor

EXCLUDE_SEG = {'site-packages', 'dist-packages', 'node_modules', '.venv', 'venv', '__pycache__',
               '.ipynb_checkpoints', '.tox', '.eggs', '.git'}
MANIFEST_RE = re.compile(r'^(requirements.*\.txt|constraints.*\.txt|setup\.cfg|pyproject\.toml|Pipfile|'
                         r'environment.*\.ya?ml|conda.*\.ya?ml)$', re.I)
MAX_PATHS = 4000
MAX_PY = 2_000_000
MAX_NB = 60_000_000
OUT_CAP = 6000
FETCH_CHUNK = 1500
READ_BYTES = 80_000_000

ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_LFS_SKIP_SMUDGE='1', GIT_ASKPASS='/bin/true',
           GCM_INTERACTIVE='never')
lock = threading.Lock()


def run(cmd, cwd=None, timeout=180, inp=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=ENV, input=inp, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, b'', b'timeout'


def key_of(repo_id):
    return repo_id.replace('/', '__')


def kind_of(path):
    base = path.rsplit('/', 1)[-1]
    if path.endswith('.py'):
        return 'py'
    if path.endswith('.ipynb'):
        return 'ipynb'
    if MANIFEST_RE.match(base):
        return 'manifest'
    return None


def as_text(x):
    if isinstance(x, list):
        return ''.join(str(i) for i in x)
    return x if isinstance(x, str) else ''


def slim_notebook(raw):
    nb = json.loads(raw)
    meta = nb.get('metadata', {}) or {}
    lang = ((meta.get('kernelspec') or {}).get('language') or (meta.get('language_info') or {}).get('name') or '')
    cells = nb.get('cells')
    if cells is None:
        cells = []
        for ws in nb.get('worksheets', []) or []:
            cells.extend(ws.get('cells', []) or [])
    out = []
    for c in cells:
        if c.get('cell_type') != 'code':
            continue
        src = as_text(c.get('source', c.get('input', '')))
        texts = []
        for o in c.get('outputs', []) or []:
            t = ''
            ot = o.get('output_type')
            if ot == 'stream':
                t = as_text(o.get('text', ''))
            elif ot in ('execute_result', 'display_data', 'pyout'):
                data = o.get('data') or {}
                t = as_text(data.get('text/plain', o.get('text', '')))
            elif ot in ('error', 'pyerr'):
                t = as_text(o.get('evalue', ''))
            if t:
                texts.append(t[:OUT_CAP])
        out.append({'src': src, 'out': '\n'.join(texts)[:2 * OUT_CAP]})
    return {'slim': 1, 'lang': str(lang).lower(), 'cells': out}


PARENT_CACHE = {}


def load_parent(parents_dir, parent):
    f = os.path.join(parents_dir, key_of(parent) + '.shas')
    if not os.path.exists(f):
        return None
    with open(f) as fh:
        return set(l.strip() for l in fh if l.strip())


def read_blobs(wd, shas):
    """Yield (sha, bytes) for locally present blobs, in bounded batches."""
    p = subprocess.run(['git', 'cat-file', '--batch'], cwd=wd, env=ENV, input=('\n'.join(shas) + '\n').encode(),
                       capture_output=True, timeout=600)
    buf = p.stdout
    pos = 0
    while pos < len(buf):
        nl = buf.index(b'\n', pos)
        head = buf[pos:nl].decode().split()
        pos = nl + 1
        if len(head) == 2 and head[1] == 'missing':
            continue
        size = int(head[2])
        yield head[0], buf[pos:pos + size]
        pos += size + 1


def harvest(stratum, repo_id, parent, out, parents_dir, tmp, pinned=None):
    t0 = time.time()
    rec = dict(stratum=stratum, repo_id=repo_id, parent=parent or None, status='ok')
    key = key_of(repo_id)
    wd = os.path.join(tmp, key)
    shutil.rmtree(wd, ignore_errors=True)
    try:
        for attempt in (1, 2):
            rc, so, se = run(['git', 'clone', '-q', '--depth', '1', '--filter=blob:none', '--no-checkout',
                              f'https://github.com/{repo_id}', wd], timeout=240)
            msg = se.decode('utf-8', 'replace')
            if rc == 0 or re.search(r'Authentication failed|not found|Repository .* disabled|access denied', msg, re.I):
                break
            shutil.rmtree(wd, ignore_errors=True)
            time.sleep(5)
        if rc != 0:
            gone = re.search(r'Authentication failed|not found|disabled|access denied', msg, re.I)
            rec['status'] = 'gone' if gone else ('timeout' if rc == 124 else 'clone_error')
            rec['error'] = msg.strip().replace('\n', ' ')[-160:]
            return rec
        rev = 'HEAD'
        if pinned:
            # analyse the commit recorded in an earlier run instead of today's head
            rc, so, se = run(['git', 'fetch', '-q', '--depth', '1', '--filter=blob:none', '--no-tags', 'origin', pinned], cwd=wd, timeout=240)
            if rc != 0:
                rec['status'] = 'pin_missing'
                rec['error'] = se.decode('utf-8', 'replace').strip().replace('\n', ' ')[-160:]
                return rec
            rev = pinned
        rc, so, se = run(['git', 'log', '-1', '--format=%H|%cI', rev], cwd=wd)
        if rc != 0 or b'|' not in so:
            rec['status'] = 'empty'
            return rec
        head, date = so.decode().strip().split('|')
        rec.update(head=head, head_date=date)
        rc, so, se = run(['git', 'ls-tree', '-r', '-z', rev], cwd=wd, timeout=120)
        entries = []
        for item in so.split(b'\0'):
            if not item:
                continue
            meta, path = item.split(b'\t', 1)
            mode, typ, sha = meta.decode().split()
            if typ != 'blob' or mode == '120000':
                continue
            entries.append((sha, path.decode('utf-8', 'replace')))
        rec['n_tree'] = len(entries)
        cand = []
        n_excl = 0
        for sha, path in entries:
            k = kind_of(path)
            if not k:
                continue
            if set(path.split('/')) & EXCLUDE_SEG:
                n_excl += 1
                continue
            cand.append((sha, path, k))
        rec['n_candidates'] = len(cand)
        rec['n_excluded_vendored'] = n_excl
        if parent:
            if parent not in PARENT_CACHE:
                with lock:
                    if parent not in PARENT_CACHE:
                        PARENT_CACHE[parent] = load_parent(parents_dir, parent)
            pset = PARENT_CACHE[parent]
            if pset is None:
                rec['status'] = 'parent_missing'
                return rec
            cand = [c for c in cand if c[0] not in pset]
            rec['n_fork_specific'] = len(cand)
        cand.sort()
        if len(cand) > MAX_PATHS:
            rec['truncated'] = len(cand)
            cand = cand[:MAX_PATHS]
        shas = sorted({c[0] for c in cand})
        for i in range(0, len(shas), FETCH_CHUNK):
            chunk = shas[i:i + FETCH_CHUNK]
            for attempt in (1, 2, 3):
                rc, so, se = run(['git', '-c', 'fetch.negotiationAlgorithm=noop', 'fetch', 'origin', '--no-tags',
                                  '--no-write-fetch-head', '--recurse-submodules=no', '--filter=blob:none', '--stdin'],
                                 cwd=wd, timeout=900, inp=('\n'.join(chunk) + '\n').encode())
                if rc == 0:
                    break
                time.sleep(5 * attempt)
            if rc != 0:
                rec['status'] = 'fetch_error' if rc != 124 else 'fetch_timeout'
                rec['error'] = se.decode('utf-8', 'replace').strip().replace('\n', ' ')[-160:]
        rc, so, se = run(['git', 'cat-file', '--batch-all-objects',
                          '--batch-check=%(objectname) %(objecttype) %(objectsize)'], cwd=wd, timeout=300)
        local = {}
        for line in so.decode().splitlines():
            oid, typ, size = line.split()
            if typ == 'blob':
                local[oid] = int(size)
        kind_by_sha = {}
        for sha, path, k in cand:
            kind_by_sha.setdefault(sha, k)
        limit = {'py': MAX_PY, 'ipynb': MAX_NB, 'manifest': MAX_PY}
        want = [s for s in shas if s in local and local[s] <= limit[kind_by_sha[s]]]
        skipped = len(shas) - len(want)
        dest_root = os.path.join(out, 'files', key)
        ext = {'py': '.py', 'ipynb': '.nb.json', 'manifest': '.manifest'}
        stored = set()
        nbytes = 0
        batch, acc = [], 0
        batches = []
        for s in want:
            batch.append(s)
            acc += local[s]
            if acc >= READ_BYTES or len(batch) >= 400:
                batches.append(batch)
                batch, acc = [], 0
        if batch:
            batches.append(batch)
        for b in batches:
            for sha, raw in read_blobs(wd, b):
                k = kind_by_sha[sha]
                if raw.startswith(b'version https://git-lfs'):
                    skipped += 1
                    continue
                if k == 'ipynb':
                    try:
                        data = json.dumps(slim_notebook(raw.decode('utf-8', 'replace'))).encode()
                    except Exception:
                        skipped += 1
                        continue
                else:
                    data = raw
                os.makedirs(dest_root, exist_ok=True)
                with open(os.path.join(dest_root, sha + ext[k]), 'wb') as fh:
                    fh.write(data)
                stored.add(sha)
                nbytes += len(data)
        idx = []
        cnt = dict(py=0, ipynb=0, manifest=0)
        for sha, path, k in cand:
            if sha in stored:
                cnt[k] += 1
                idx.append(dict(repo_id=repo_id, path=path, kind=k, blob=sha, size=local[sha],
                                store=f'files/{key}/{sha}{ext[k]}'))
        rec.update(n_py=cnt['py'], n_ipynb=cnt['ipynb'], n_manifest=cnt['manifest'], n_skipped=skipped,
                   stored_bytes=nbytes)
        with lock:
            with open(os.path.join(out, 'files.jsonl'), 'a') as fh:
                for r in idx:
                    fh.write(json.dumps(r) + '\n')
        return rec
    except Exception as e:
        rec['status'] = 'exception'
        rec['error'] = repr(e)[:200]
        return rec
    finally:
        rec['secs'] = round(time.time() - t0, 1)
        shutil.rmtree(wd, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--parents', default='')
    ap.add_argument('--tmp', default=os.path.join(os.getcwd(), 'tmp_clones'), help='scratch directory for the clones')
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--pinned', default='', help='repositories.tsv of an earlier run: analyse the commits recorded there')
    a = ap.parse_args()
    pins = {}
    if a.pinned:
        for l in open(a.pinned):
            c = l.rstrip('\n').split('\t')
            if len(c) >= 5 and re.fullmatch(r'[0-9a-f]{40}', c[4]):
                pins[c[1].lower()] = c[4]
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(a.tmp, exist_ok=True)
    man = os.path.join(a.out, 'manifest.jsonl')
    done = set()
    if os.path.exists(man):
        for l in open(man):
            try:
                done.add(json.loads(l)['repo_id'].lower())
            except Exception:
                pass
    todo = []
    for l in open(a.list):
        p = l.rstrip('\n').split('\t')
        if len(p) < 2 or p[1].lower() in done:
            continue
        todo.append((p[0], p[1], p[2] if len(p) > 2 else ''))
    print(f'{len(todo)} repositories to harvest ({len(done)} already done)', flush=True)
    n = 0
    t0 = time.time()
    with ThreadPoolExecutor(a.workers) as ex:
        for rec in ex.map(lambda t: harvest(t[0], t[1], t[2], a.out, a.parents, a.tmp, pins.get(t[1].lower())), todo):
            with lock:
                with open(man, 'a') as fh:
                    fh.write(json.dumps(rec) + '\n')
            n += 1
            if n % 25 == 0:
                print(f'{n}/{len(todo)} done, {time.time() - t0:.0f}s', flush=True)
    print('finished', n, f'{time.time() - t0:.0f}s', flush=True)


if __name__ == '__main__':
    main()
