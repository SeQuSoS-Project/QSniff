#!/usr/bin/env python3
"""For every file with a QS1/QS2 finding, look up when that file was last changed and when its path was
first added, from a bare blob-less clone (commits and trees only; no file contents are downloaded).
Files that an earlier run has already looked up are kept and not fetched again.
Usage: file_dates.py CORPUS_DIR OUT_DIR TMP_DIR   -> writes OUT_DIR/file_dates.jsonl
"""
import json, os, subprocess, sys, shutil, collections
corpus, out, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_LFS_SKIP_SMUDGE='1', GIT_ASKPASS='/bin/true')
F = [json.loads(l) for l in open(os.path.join(out, 'findings.jsonl'))]
want = collections.defaultdict(set)
for f in F:
    if f['smell'] in ('QS1', 'QS2'):
        want[f['repo_id']].add(f['path'])
man = {}
for l in open(os.path.join(corpus, 'manifest.jsonl')):
    d = json.loads(l); man[d['repo_id']] = d
rows = []
dest = os.path.join(out, 'file_dates.jsonl')
if os.path.exists(dest):                      # keep what an earlier run has already looked up
    rows = [json.loads(l) for l in open(dest)]
    for r in rows:
        want[r['repo_id']].discard(r['path'])
    want = {k: v for k, v in want.items() if v}
for repo, paths in sorted(want.items()):
    wd = os.path.join(tmp, repo.replace('/', '__'))
    shutil.rmtree(wd, ignore_errors=True)
    p = subprocess.run(['git', 'clone', '-q', '--bare', '--filter=blob:none', '--single-branch', f'https://github.com/{repo}', wd],
                       env=ENV, capture_output=True, timeout=1800)
    if p.returncode != 0:
        print(repo, 'CLONE_FAILED', p.stderr.decode('utf-8', 'replace')[-100:], flush=True)
        continue
    head = man[repo]['head']
    have = subprocess.run(['git', 'cat-file', '-e', head + '^{commit}'], cwd=wd, env=ENV).returncode == 0
    ref = head if have else 'HEAD'
    for path in sorted(paths):
        last = subprocess.run(['git', 'log', '-1', '--format=%cI', ref, '--', path], cwd=wd, env=ENV, capture_output=True).stdout.decode().strip()
        added = subprocess.run(['git', 'log', '--diff-filter=A', '--format=%cI', ref, '--', path], cwd=wd, env=ENV, capture_output=True).stdout.decode().strip().split('\n')
        rows.append(dict(repo_id=repo, path=path, head_same=have, last_changed=last, first_added=added[-1] if added and added[-1] else None))
    shutil.rmtree(wd, ignore_errors=True)
    print(repo.split('/')[0][:3] + '…', len(paths), 'files', 'head ok' if have else 'head moved', flush=True)
with open(dest, 'w') as fh:
    for r in rows:
        fh.write(json.dumps(r) + '\n')
print('rows', len(rows))
