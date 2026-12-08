#!/usr/bin/env python3
"""Write the private working sheets for the authors. None of these files belongs in the public package:
they point to the file and line of credentials in public repositories.

Usage: make_sheets.py CORPUS_DIR OUT_DIR VALIDATION_DIR DEST_DIR

  VALIDATION_DIR/labels_v2.csv            gets three helper columns (url, cell, excerpt) if they are missing
  DEST_DIR/PRIVATE-second-rater-sheet.csv a stratified subset without any label, for a second rater
  DEST_DIR/PRIVATE-credential-locations.csv every credential finding and committed account file with a key

Excerpts are masked: no credential value is written anywhere.
"""
import csv, json, os, random, sys

corpus, out, vdir, dest = sys.argv[1:5]
os.environ.setdefault('CORPUS', corpus)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sample_v2  # noqa: E402

man = {json.loads(l)['repo_id']: json.loads(l) for l in open(os.path.join(corpus, 'manifest.jsonl'))}
F = [json.loads(l) for l in open(os.path.join(out, 'findings.jsonl'))]
by_key = {}
for f in F:
    by_key.setdefault(sample_v2.key(f), f)
S = {s['vid']: s for s in sample_v2.build_sample(out, vdir)}
dates = {}
p = os.path.join(out, 'file_dates.jsonl')
if os.path.exists(p):
    for l in open(p):
        d = json.loads(l)
        dates[(d['repo_id'], d['path'])] = d


def url(repo, path):
    return f"https://github.com/{repo}/blob/{man[repo]['head']}/{path}"


DEFINITION = {
    ('QS1', 'smell'): 'The flagged text contains a provider credential as a string literal (argument of an account or service constructor, '
                      'token variable, comment or magic). A placeholder or an obviously fabricated string is incorrect.',
    ('QS2', 'smell'): 'A stored cell output of the notebook shows a provider credential.',
    ('QS3', 'smell'): 'The flagged call is one of the loaders AND the path or bytes it loads reach the enclosing function as a parameter, '
                      'from the command line, the environment, a prompt or the network.',
    ('QS3', 'indicator'): 'The flagged call is one of the loaders (qpy.load, pickle family, numpy.load(allow_pickle=True), torch.load without '
                          'weights_only, yaml.load without a safe loader). Also give the origin of the loaded data in the column origin.',
    ('QS4', 'smell'): 'The text passed to the OpenQASM parser is built or altered with string operations on non-constant parts.',
    ('QS5', 'smell'): 'A connection to a quantum provider is made with certificate verification disabled or over a cleartext endpoint.',
    ('QS6', 'smell'): 'An install command issued by the program fixes qiskit or qiskit-terra to the release shown.',
    ('QS6', 'indicator'): 'An install command issued by the program names a Qiskit-family package without fixing its version.',
}

LOADER_TASK = ('label: is the flagged call one of the loaders (qpy.load, pickle family, numpy.load(allow_pickle=True), torch.load without '
               'weights_only, yaml.load without a safe loader)? origin: where do the path or bytes come from: literal (fixed by the program), '
               'memory (written by the same function just before), caller (parameter of the enclosing function, command line, environment, '
               'prompt), remote (network), or cannot tell.')

# ---------------------------------------------------------------- 1. helper columns in the label file
lab_path = os.path.join(vdir, 'labels_v2.csv')
rows = list(csv.DictReader(open(lab_path, encoding='utf-8')))
for r in rows:
    s = S[int(r['vid'])]
    f = by_key.get((r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype']), {})
    r['cell'] = '' if f.get('cell') is None else f.get('cell')
    r['url'] = url(r['repo_id'], r['path'])
    r['excerpt'] = ' || '.join(x.strip() for x in sample_v2.excerpt(s, out, 1))
fields = ['vid', 'group', 'smell', 'subtype', 'level', 'stratum', 'role', 'kind', 'repo_id', 'path', 'line', 'cell', 'api', 'label', 'origin',
          'author_label', 'author_origin', 'note', 'detector_origin', 'url', 'excerpt']
with open(lab_path, 'w', newline='', encoding='utf-8') as fh:
    w = csv.DictWriter(fh, fieldnames=fields, extrasaction='ignore')
    w.writeheader()
    w.writerows(rows)

# ---------------------------------------------------------------- 2. sheet for the second rater
rng = random.Random(20261201)
strata = {}
for r in rows:
    strata.setdefault((r['group'], r['smell'], r['level']), []).append(r)
pick = []
for (group, smell, level), lst in sorted(strata.items()):
    forced = [r for r in lst if r['label'].strip().upper() != 'TP']            # every rejected or undecided first-pass item
    rest = [r for r in lst if r['label'].strip().upper() == 'TP']
    n = max(0, (6 if group == 'dev' else 8) - len(forced))
    pick += forced + (rest if len(rest) <= n else rng.sample(rest, n))
rng.shuffle(pick)
os.makedirs(dest, exist_ok=True)
with open(os.path.join(dest, 'PRIVATE-second-rater-sheet.csv'), 'w', newline='', encoding='utf-8') as fh:
    w = csv.writer(fh)
    w.writerow(['vid', 'label', 'origin', 'smell', 'level', 'definition', 'url', 'kind', 'line', 'cell', 'excerpt'])
    for r in pick:
        loader = r['smell'] == 'QS3'      # the rater must not know at which level the detector reported a loader call
        w.writerow([r['vid'], '', '', r['smell'], '' if loader else r['level'], LOADER_TASK if loader else DEFINITION[(r['smell'], r['level'])],
                    r['url'], r['kind'], r['line'], r['cell'], r['excerpt']])

# ---------------------------------------------------------------- 3. credential locations
REJ = {(r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype']) for r in rows
       if ((r.get('author_label') or '').strip() or r['label']).strip().upper() == 'FP'}
FORMAT = {'ibm_cloud': 'current platform (44 characters)', 'ibm_legacy': 'classic platform, retired (128 hexadecimal digits)',
          'bare128': 'classic platform, retired (128 hexadecimal digits)', 'other_secret': 'other vendor'}
loc = []
for f in F:
    if f['smell'] not in ('QS1', 'QS2') or sample_v2.key(f) in REJ:
        continue
    d = dates.get((f['repo_id'], f['path']), {})
    loc.append(dict(priority=1 if f['subtype'] == 'ibm_cloud' else (2 if f['subtype'] == 'other_secret' else 3),
                    list=f['stratum'], repo=f['repo_id'], path=f['path'], line=f['line'], cell='' if f.get('cell') is None else f['cell'],
                    where='stored cell output' if f['smell'] == 'QS2' else 'program text', format=FORMAT.get(f['subtype'], f['subtype']),
                    interface=f.get('api') or '', last_changed=(d.get('last_changed') or '')[:10], url=url(f['repo_id'], f['path'])))
p = os.path.join(out, 'account_files.jsonl')
if os.path.exists(p):
    for l in open(p):
        r = json.loads(l)
        for x in r['files']:
            if x.get('ibm_cloud') or x.get('ibm_legacy'):
                loc.append(dict(priority=1 if x.get('ibm_cloud') else 3, list=r['stratum'], repo=r['repo_id'], path=x['path'], line='', cell='',
                                where='committed account file', format=FORMAT['ibm_cloud' if x.get('ibm_cloud') else 'ibm_legacy'],
                                interface='environment variable', last_changed=man[r['repo_id']]['head_date'][:10],
                                url=url(r['repo_id'], x['path'])))
extra = os.path.join(vdir, 'other_credentials.csv')         # found by hand among the other detect-secrets hits
if os.path.exists(extra):
    for r in csv.DictReader(open(extra, encoding='utf-8')):
        loc.append(dict(priority=2, list=man[r['repo_id']]['stratum'], repo=r['repo_id'], path=r['path'], line=r['line'], cell='',
                        where='program text', format=r['format'], interface=r['context'], last_changed='', url=url(r['repo_id'], r['path'])))
loc.sort(key=lambda d: (d['priority'], d['repo'], d['path'], str(d['line'])))
with open(os.path.join(dest, 'PRIVATE-credential-locations.csv'), 'w', newline='', encoding='utf-8') as fh:
    w = csv.DictWriter(fh, fieldnames=['priority', 'list', 'repo', 'path', 'line', 'cell', 'where', 'format', 'interface', 'last_changed', 'url'])
    w.writeheader()
    w.writerows(loc)
print('label rows', len(rows), '| second-rater subset', len(pick), '| credential locations', len(loc),
      '| priority 1:', sum(d['priority'] == 1 for d in loc), 'in', len({d['repo'] for d in loc if d['priority'] == 1}), 'repositories')
