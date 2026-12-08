#!/usr/bin/env python3
"""For each parent repository, list every blob id that occurs anywhere in its history
(all branches). A fork's file is "fork-specific" when its blob id is not in this set.

Uses a bare, blob-less clone: only commits and trees are downloaded.
Usage: parent_blobs.py parents.txt OUT_DIR [TMP_DIR]
"""
import os, subprocess, sys, shutil, time

ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_LFS_SKIP_SMUDGE='1', GIT_ASKPASS='/bin/true')
lst, out = sys.argv[1], sys.argv[2]
tmp = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.getcwd(), 'tmp_parents')
os.makedirs(out, exist_ok=True)
os.makedirs(tmp, exist_ok=True)
for line in open(lst):
    repo = line.strip()
    if not repo:
        continue
    key = repo.replace('/', '__')
    dst = os.path.join(out, key + '.shas')
    if os.path.exists(dst):
        continue
    wd = os.path.join(tmp, key)
    shutil.rmtree(wd, ignore_errors=True)
    t0 = time.time()
    p = subprocess.run(['git', 'clone', '-q', '--bare', '--filter=blob:none', f'https://github.com/{repo}', wd],
                       env=ENV, capture_output=True, timeout=3000)
    if p.returncode != 0:
        print(f'{repo}\tCLONE_FAILED\t{p.stderr.decode("utf-8", "replace").strip()[-120:]}', flush=True)
        shutil.rmtree(wd, ignore_errors=True)
        continue
    q = subprocess.run(['git', 'rev-list', '--objects', '--all', '--missing=print'], cwd=wd, env=ENV,
                       capture_output=True, timeout=3000)
    shas = set()
    for l in q.stdout.split(b'\n'):
        if not l:
            continue
        tok = l.split(b' ', 1)[0].decode()
        shas.add(tok.lstrip('?'))
    with open(dst, 'w') as fh:
        fh.write('\n'.join(sorted(shas)) + '\n')
    n_commits = subprocess.run(['git', 'rev-list', '--all', '--count'], cwd=wd, env=ENV, capture_output=True).stdout.decode().strip()
    print(f'{repo}\tok\tobjects={len(shas)}\tcommits={n_commits}\t{time.time() - t0:.0f}s', flush=True)
    shutil.rmtree(wd, ignore_errors=True)
