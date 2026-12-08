#!/usr/bin/env python3
"""Inspection sample of the revision round (detector 2.0).

Usage: sample_v2.py OUT_DIR VALIDATION_DIR [print FIRST_VID LAST_VID]

Development lists (P, E, T), on which the rules were written:
  * the findings inspected for detector 1.x that still exist (their identifiers 1..223 are kept),
  * every new QS1 finding and every advisory pin not inspected before (identifiers from 301).
Held-out list N, collected after the rules were frozen (identifiers from 501):
  * every QS1, QS2, QS4, QS5 finding and every advisory pin,
  * random samples of loader calls (40 at smell level, 30 at indicator level) and of floating installs (10).

The sample file never contains a credential. In the excerpts every string literal of 12 or more characters on
a credential line is replaced by its length, and long hexadecimal or base64-like runs are masked everywhere.
The detector's own label for the origin of loaded data is not shown, so that it can be assigned by hand.
Set the environment variable CORPUS to the corpus directory to see the original text of blanked magic lines.
"""
import csv, json, os, random, re, sys

SEED = 20261130
RED = re.compile(r'[0-9a-fA-F]{40,}|[A-Za-z0-9_\-+/=]{32,}')
STR = re.compile(r'''(['"])([^'"\n]{12,})\1''')
BARE = re.compile(r'(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])')
STOP = {'pickle', 'load', 'loads', 'qpy', 'np', 'numpy', 'torch', 'yaml', 'open', 'rb', 'r', 'f', 'allow_pickle', 'True', 'False',
        'self', 'os', 'path', 'join', 'with', 'as', 'return', 'Loader', 'map_location', 'dill', 'joblib', 'io', 'cloudpickle'}


def red(line, strict):
    if strict:
        line = STR.sub(lambda m: f'{m.group(1)}<STR:{len(m.group(2))}>{m.group(1)}', line)
        line = BARE.sub(lambda m: m.group(0) if re.fullmatch(r'[A-Za-z_]+', m.group(0)) else f'<RED:{len(m.group(0))}>', line)
    return RED.sub(lambda m: f'<RED:{len(m.group(0))}>', line)[:190]


def key(f):
    return (f['repo_id'], f['path'], int(f['line']), f['smell'], f['subtype'])


def item(vid, group, f, carried=None):
    return dict(vid=vid, group=group, smell=f['smell'], subtype=f['subtype'], level=f.get('level', 'smell'),
                stratum=f['stratum'], role=f['role'], kind=f['kind'], repo_id=f['repo_id'], path=f['path'], line=f['line'],
                end_line=f.get('end_line') or f['line'], blob=f['blob'], api=f.get('api'), form=f.get('form'),
                lit_lines=f.get('lit_lines'), origin=f.get('origin'), version=f.get('version'), carried=carried, cell=f.get('cell'))


def build_sample(out, vdir):
    """Draw the sample once (fixed seed); later calls read the stored file."""
    sp = os.path.join(vdir, 'sample_v2.jsonl')
    if os.path.exists(sp):
        return [json.loads(l) for l in open(sp)]
    F = [json.loads(l) for l in open(os.path.join(out, 'findings.jsonl'))]
    F.sort(key=lambda f: (f['repo_id'], f['path'], f['line'], f['smell'], f['subtype']))
    by_key = {}
    for f in F:
        by_key.setdefault(key(f), f)
    sample, seen = [], set()
    p_old = os.path.join(vdir, 'labels_v1_delivered.csv')      # private: it holds locations of credential findings
    old = list(csv.DictReader(open(p_old, encoding='utf-8'))) if os.path.exists(p_old) else []
    if not old:
        print('note: labels_v1_delivered.csv not found; the findings inspected for detector 1.x are not carried over', file=sys.stderr)
    for r in old:
        k = (r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype'])
        if k in by_key:
            sample.append(item(int(r['vid']), 'dev', by_key[k], carried=True))
            seen.add(k)
    vid = 301
    for f in F:
        if f['stratum'] == 'N' or key(f) in seen:
            continue
        if f['smell'] == 'QS1' or (f['smell'] == 'QS6' and f['subtype'] == 'advisory_pin') or f['smell'] in ('QS2', 'QS4', 'QS5'):
            sample.append(item(vid, 'dev', f))
            seen.add(key(f))
            vid += 1
    rng = random.Random(SEED)
    vid = 501
    N = [f for f in F if f['stratum'] == 'N']
    for f in N:
        if f['smell'] in ('QS1', 'QS2', 'QS4', 'QS5') or (f['smell'] == 'QS6' and f['subtype'] == 'advisory_pin'):
            sample.append(item(vid, 'heldout', f))
            vid += 1
    for pred, n in ((lambda f: f['smell'] == 'QS3' and f['level'] == 'smell', 40),
                    (lambda f: f['smell'] == 'QS3' and f['level'] == 'indicator', 30),
                    (lambda f: f['smell'] == 'QS6' and f['subtype'] != 'advisory_pin', 10)):
        pool = [f for f in N if pred(f)]
        pick = pool if n >= len(pool) else rng.sample(pool, n)
        pick.sort(key=lambda f: (f['repo_id'], f['path'], f['line']))
        for f in pick:
            sample.append(item(vid, 'heldout', f))
            vid += 1
    os.makedirs(vdir, exist_ok=True)
    with open(sp, 'w') as fh:
        for s in sample:
            fh.write(json.dumps(s) + '\n')
    return sample


_store = None


def raw_line(s):
    """The original line of a finding whose line was blanked in the synthetic text (magics, shell escapes)."""
    global _store
    corpus = os.environ.get('CORPUS')
    if not corpus:
        return None
    if _store is None:
        _store = {(r['repo_id'], r['path']): r['store'] for r in map(json.loads, open(os.path.join(corpus, 'files.jsonl')))}
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import detect
    try:
        raw = open(os.path.join(corpus, _store[(s['repo_id'], s['path'])]), encoding='utf-8', errors='replace').read()
        return detect.Source(raw, s['kind']).raw_lines[s['line'] - 1]
    except Exception:       # noqa
        return None


def _loader_context(s, lines):
    ln = s['line']
    call = ' '.join(x.strip() for x in lines[ln - 1:s['end_line']])
    names = set(re.findall(r'[A-Za-z_][A-Za-z0-9_]*', call)) - STOP
    indent = len(lines[ln - 1]) - len(lines[ln - 1].lstrip())
    keep = {}
    for k in range(ln - 1, max(0, ln - 45), -1):
        t = lines[k - 1]
        st = t.strip()
        ind = len(t) - len(t.lstrip())
        if not st:
            continue
        if re.match(r'(async\s+)?def\s', st) and ind < indent and 'def' not in keep:
            keep['def'] = k
        if k >= ln - 6 and re.search(r'\bopen\(|BytesIO|dump', st):
            keep[k] = k
        if any(re.search(r'\b' + re.escape(n) + r'\b\s*(=[^=]|\bin\b)', st) or re.search(r'\bas\s+' + re.escape(n) + r'\b', st)
               or re.search(r'\bfor\s+' + re.escape(n) + r'\b', st) for n in names):
            keep[k] = k
        if len(keep) >= 5:
            break
    res = ['     ' + red(lines[k - 1].strip(), False)[:150] for k in sorted(set(keep.values()))]
    res.append('   > ' + red(call, False)[:170])
    return res


def excerpt(s, out, before=1):
    """Masked lines of context for one sampled finding ('>' marks the flagged lines)."""
    strict = s['smell'] in ('QS1', 'QS2')
    p = os.path.join(out, 'synth', s['blob'] + '.py')
    lines = open(p, encoding='utf-8', errors='replace').read().split('\n') if os.path.exists(p) else []
    if not lines:
        return []
    if s['smell'] == 'QS3':
        return _loader_context(s, lines)
    res = []
    want = set(range(max(1, s['line'] - before), min(len(lines), s['end_line']) + 1)) | set(s.get('lit_lines') or [])
    if s['smell'] == 'QS4':
        m = re.search(r'(?:from_qasm_str|loads)\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)]', ' '.join(lines[s['line'] - 1:s['end_line'] + 1]))
        if m:
            pat = re.compile(r'^\s*' + re.escape(m.group(1)) + r'\s*(\+)?=[^=]')
            found = [k for k in range(s['line'] - 1, max(0, s['line'] - 60), -1) if pat.match(lines[k - 1])][:2]
            for k in found:
                want.update((k, k + 1))
    for k in sorted(want)[:8]:
        if 1 <= k <= len(lines):
            t = red(lines[k - 1].strip(), strict)
            if t == 'pass' and k == s['line']:
                r = raw_line(s)
                if r is not None:
                    t = 'RAW: ' + red(r.strip(), strict)
            if t:
                res.append(('  > ' if s['line'] <= k <= s['end_line'] else '    ') + t)
    if s['smell'] == 'QS2':
        po = os.path.join(out, 'synth', s['blob'] + '.out.txt')
        if os.path.exists(po):
            n = 0
            for l in open(po, encoding='utf-8', errors='replace'):
                if re.search(r'[0-9a-fA-F]{128}|[A-Za-z0-9_\-]{44}', l) and n < 3:
                    res.append('  o ' + red(l.strip(), True)[:190])
                    n += 1
    return res


def main():
    out, vdir = sys.argv[1], sys.argv[2]
    S = build_sample(out, vdir)
    if len(sys.argv) > 3 and sys.argv[3] == 'print':
        a, b = int(sys.argv[4]), int(sys.argv[5])
        before = int(os.environ.get('B', 1))
        for s in S:
            if not a <= s['vid'] <= b:
                continue
            extra = f" form={s['form']}" if s.get('form') else ''
            extra += f" v={s['version']}" if s.get('version') else ''
            print(f"#{s['vid']} {s['smell']}/{s['subtype']} {s['role']}/{s['kind']} {s['repo_id'].split('/')[1][:20]}:"
                  f"{os.path.basename(s['path'])[:30]} api={s['api']}{extra}")
            for line in excerpt(s, out, before):
                print(line)
    else:
        from collections import Counter
        print(len(S), sorted(Counter((s['group'], s['smell'], s['subtype'], s['level']) for s in S).items()))


if __name__ == '__main__':
    main()
