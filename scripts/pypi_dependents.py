#!/usr/bin/env python3
"""List PyPI projects whose latest release declares a dependency on a Qiskit package.

PyPI has no reverse-dependency index, so the candidates are the projects whose normalised name starts with
"q" or contains a quantum-related stem (STEMS below). For every candidate the JSON API gives the declared
requirements of the latest release, the date of the first upload and the project links.

Usage: pypi_dependents.py SIMPLE_INDEX.json OUT_DIR
  SIMPLE_INDEX.json: https://pypi.org/simple/ fetched with  Accept: application/vnd.pypi.simple.v1+json
                     (or a stored list of project names, one per line, as .txt or .txt.gz)
Writes OUT_DIR/candidates.jsonl (one row per candidate that exists) and OUT_DIR/dependents.tsv.
"""
import concurrent.futures as cf, json, os, re, sys, urllib.request, urllib.error

STEMS = r'qiskit|quantum|qubit|qasm|qaoa|vqe|qpu|qml|qudit|qsim|braket|cirq|pennylane|tket|qnn|qkd|qec|qsvm|qgan|qrng|^q[a-z]'
idx, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
norm = lambda n: re.sub(r'[-_.]+', '-', n).lower()
if idx.endswith(('.txt', '.txt.gz')):          # a stored list of project names, one per line
    import gzip
    opener = gzip.open if idx.endswith('.gz') else open
    names = sorted({norm(l.strip()) for l in opener(idx, 'rt') if l.strip()})
else:
    names = sorted({norm(p['name']) for p in json.load(open(idx))['projects']})
cands = [n for n in names if re.search(STEMS, n)]
GH = re.compile(r'github\.com[/:]([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)', re.I)
SKIP_OWNER = {'sponsors', 'orgs', 'apps', 'marketplace', 'features', 'topics', 'about'}


def fetch(name):
    for _ in range(3):
        try:
            with urllib.request.urlopen(f'https://pypi.org/pypi/{name}/json', timeout=40) as r:
                d = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            err = e
        except Exception as e:
            err = e
    else:
        return dict(name=name, error=str(err))
    info = d.get('info') or {}
    reqs = info.get('requires_dist') or []
    q = []
    for r in reqs:
        m = re.match(r'^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)', r)
        if m and (norm(m.group(1)) == 'qiskit' or norm(m.group(1)).startswith('qiskit-')):
            q.append((norm(m.group(1)), 'extra ==' in r or "extra==" in r))
    ups = [f['upload_time'][:10] for fl in (d.get('releases') or {}).values() for f in fl]
    urls = [info.get('home_page') or '', info.get('download_url') or ''] + list((info.get('project_urls') or {}).values())
    repos = []
    for u in urls:
        for m in GH.finditer(u or ''):
            o, r = m.group(1), re.sub(r'\.git$', '', m.group(2))
            if o.lower() not in SKIP_OWNER and r:
                repos.append(o + '/' + r)
    return dict(name=name, version=info.get('version'), first_upload=min(ups) if ups else None, last_upload=max(ups) if ups else None,
                n_releases=len(d.get('releases') or {}), qiskit_reqs=sorted({a for a, _ in q}),
                qiskit_required=any(not opt for _, opt in q), repos=sorted(set(repos), key=repos.index) if repos else [])


rows = []
with cf.ThreadPoolExecutor(12) as ex:
    for i, r in enumerate(ex.map(fetch, cands)):
        if r:
            rows.append(r)
with open(os.path.join(out, 'candidates.jsonl'), 'w') as fh:
    for r in rows:
        fh.write(json.dumps(r) + '\n')
dep = [r for r in rows if r.get('qiskit_reqs')]
with open(os.path.join(out, 'dependents.tsv'), 'w') as fh:
    fh.write('package\tversion\tfirst_upload\tlast_upload\trequired\tqiskit_requirements\trepository\n')
    for r in dep:
        fh.write('\t'.join([r['name'], r['version'] or '', r['first_upload'] or '', r['last_upload'] or '',
                            'yes' if r['qiskit_required'] else 'extra', ','.join(r['qiskit_reqs']), r['repos'][0] if r['repos'] else '']) + '\n')
print('names', len(names), '| candidates', len(cands), '| found', len(rows), '| errors', sum(1 for r in rows if r.get('error')),
      '| with a Qiskit requirement', len(dep), '| with a GitHub link', sum(1 for r in dep if r['repos']))
