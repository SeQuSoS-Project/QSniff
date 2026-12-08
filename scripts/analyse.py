#!/usr/bin/env python3
"""Recompute every number reported in the paper from the detector output (detector 2.0).

Usage: analyse.py CORPUS_DIR OUT_DIR PAPER_DIR VALIDATION_DIR

Reads   CORPUS_DIR/manifest.jsonl, files.jsonl and the stored files
        OUT_DIR/files.jsonl, findings.jsonl, file_dates.jsonl, account_files.jsonl, base/{bandit,ds}.json, synth/
        VALIDATION_DIR/labels_v2.csv            first-pass labels, author labels (if filled in)
        VALIDATION_DIR/second_rater.csv         optional: vid,label of a second rater
        data/                                   release lists, list funnels, categories of list P
Writes  OUT_DIR/analysis.json                   all numbers (also used by the figure scripts)
        PAPER_DIR/results.tex                   one \\newcommand per number used in the text
        PAPER_DIR/tab_*.tex                     table bodies
Nothing in these outputs identifies a repository or a credential.

Lists: P, E and T are the development lists (the rules were written on them); N is the held-out list.
Findings that the inspection rejected are removed before anything is counted.
"""
import ast, collections, configparser, csv, datetime, json, math, os, re, statistics, sys, tomllib

import yaml
from packaging.requirements import Requirement, InvalidRequirement
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version, InvalidVersion

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import advisories  # noqa: E402
import detect      # noqa: E402  (classify_secret only)

CORPUS, OUT, PAPER, VAL = sys.argv[1:5]
DATA = os.path.join(os.path.dirname(HERE), 'data')
SNAP = {'dev': datetime.date(2026, 11, 13), 'N': datetime.date(2026, 11, 30)}
SUNSET = datetime.date(2025, 7, 1)      # shutdown of the classic IBM Quantum platform
C = collections.Counter
DD = collections.defaultdict


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


LISTS = collections.OrderedDict([
    ('P', lambda s: s in ('P', 'P+E')), ('E', lambda s: s in ('E', 'P+E')), ('T', lambda s: s == 'T'),
    ('N', lambda s: s == 'N'), ('Dev', lambda s: s != 'N'), ('All', lambda s: True)])


def grp(s):
    return 'N' if s == 'N' else 'dev'


# ---------------------------------------------------------------- load
man = {}
for l in open(os.path.join(CORPUS, 'manifest.jsonl')):
    d = json.loads(l)
    man[d['repo_id']] = d
files = [json.loads(l) for l in open(os.path.join(OUT, 'files.jsonl'))]
findings_raw = [json.loads(l) for l in open(os.path.join(OUT, 'findings.jsonl'))]
for f in findings_raw:
    f.setdefault('level', 'smell')
corpus_idx = [json.loads(l) for l in open(os.path.join(CORPUS, 'files.jsonl'))]
store = {(r['repo_id'], r['path']): r['store'] for r in corpus_idx}

lab_path = os.path.join(VAL, 'labels_v2.csv')
label_rows = list(csv.DictReader(open(lab_path, encoding='utf-8'))) if os.path.exists(lab_path) else []


def final_label(r):
    """The author's label where one has been entered, else the first-pass label."""
    a = (r.get('author_label') or '').strip().upper()
    return a if a in ('TP', 'FP', '?') else r['label'].strip().upper()


def final_origin(r):
    a = (r.get('author_origin') or '').strip().lower()
    return a if a else (r.get('origin') or '').strip().lower()


def fkey(f):
    return (f['repo_id'], f['path'], int(f['line']), f['smell'], f['subtype'])


REJECTED = {(r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype']) for r in label_rows if final_label(r) == 'FP'}
findings = [f for f in findings_raw if fkey(f) not in REJECTED]

R = {}          # everything that ends up in analysis.json
M = {}          # LaTeX macros


def num(x):
    if isinstance(x, float):
        return f'{x:.1f}'
    return f'{x:,}'.replace(',', '{,}')


def macro(name, value):
    assert re.fullmatch(r'[A-Za-z]+', name), name
    assert name not in M, name
    M[name] = value if isinstance(value, str) else num(value)


def pct(k, n, digits=1):
    return f'{100 * k / n:.{digits}f}' if n else '0.0'


# ---------------------------------------------------------------- corpus
qfiles = [f for f in files if f['is_qiskit']]
nt = [f for f in qfiles if f['role'] != 'test']
corp = {}
for name, pred in LISTS.items():
    rows = [m for m in man.values() if pred(m['stratum'])]
    ok = [m for m in rows if m['status'] == 'ok']
    qf = [f for f in qfiles if pred(f['stratum'])]
    heads = sorted(m['head_date'][:10] for m in ok if m.get('head_date'))
    corp[name] = dict(
        listed=len(rows), accessible=len(ok), status=dict(C(m['status'] for m in rows)),
        repos_q=len({f['repo_id'] for f in qf}), repos_q_nt=len({f['repo_id'] for f in qf if f['role'] != 'test'}),
        files_indexed=sum(1 for f in files if pred(f['stratum'])),
        qfiles=len(qf), q_py=sum(1 for f in qf if f['kind'] == 'py'), q_nb=sum(1 for f in qf if f['kind'] == 'ipynb'),
        q_nt=sum(1 for f in qf if f['role'] != 'test'), q_test=sum(1 for f in qf if f['role'] == 'test'),
        q_src=sum(1 for f in qf if f['role'] == 'src'), q_docs=sum(1 for f in qf if f['role'] == 'docs'),
        kloc=round(sum(f['lines'] for f in qf) / 1000),
        head_2026=sum(1 for h in heads if h[:4] == '2026'), head_after_sunset=sum(1 for h in heads if h >= SUNSET.isoformat()),
        head_median=heads[len(heads) // 2] if heads else None, head_min=heads[0] if heads else None, head_max=heads[-1] if heads else None)
R['corpus'] = corp
R['overlap_PE'] = sum(1 for m in man.values() if m['stratum'] == 'P+E')
R['files_all'] = dict(indexed=len(corpus_idx), code=len(files), manifests=sum(1 for r in corpus_idx if r['kind'] == 'manifest'),
                      parse=dict(C(f['parse'] for f in files)), unique_q_blobs=len({f['blob'] for f in qfiles}))
t_rows = [m for m in man.values() if m['stratum'] == 'T']
R['T'] = dict(listed=len(t_rows), accessible=sum(1 for m in t_rows if m['status'] == 'ok'),
              with_specific=sum(1 for m in t_rows if (m.get('n_fork_specific') or 0) > 0),
              parents=len({m['parent'] for m in t_rows if m.get('parent')}))
R['funnel'] = json.load(open(os.path.join(DATA, 'funnel.json')))
DEN = {name: corp[name]['repos_q_nt'] for name in LISTS}        # repositories with a non-test Qiskit program
nt_repos = {name: {f['repo_id'] for f in nt if pred(f['stratum'])} for name, pred in LISTS.items()}

# framework repositories: the SDK itself and the packages of the Qiskit organisation
ORG = {r for r in man if r.split('/')[0] == 'Qiskit'}
SDK = 'Qiskit/qiskit'

# ---------------------------------------------------------------- prevalence
LOADER_OTHER = ('numpy', 'torch', 'yaml')


def smell(f):
    return f['level'] == 'smell'


GROUPS = collections.OrderedDict([
    ('QS1', lambda f: f['smell'] == 'QS1'),
    ('QS2', lambda f: f['smell'] == 'QS2'),
    ('QS3', lambda f: f['smell'] == 'QS3' and smell(f)),
    ('QS3qpy', lambda f: f['smell'] == 'QS3' and smell(f) and f['subtype'] == 'qpy'),
    ('QS3pickle', lambda f: f['smell'] == 'QS3' and smell(f) and f['subtype'] == 'pickle'),
    ('QS3other', lambda f: f['smell'] == 'QS3' and smell(f) and f['subtype'] in LOADER_OTHER),
    ('QS4', lambda f: f['smell'] == 'QS4'),
    ('QS5', lambda f: f['smell'] == 'QS5'),
    ('QS6', lambda f: f['smell'] == 'QS6' and smell(f)),
    ('Any', smell),
    ('AnyQ', lambda f: smell(f) and (f['smell'] != 'QS3' or f['subtype'] == 'qpy')),
    ('L', lambda f: f['smell'] == 'QS3'),
    ('Lqpy', lambda f: f['smell'] == 'QS3' and f['subtype'] == 'qpy'),
    ('Lpickle', lambda f: f['smell'] == 'QS3' and f['subtype'] == 'pickle'),
    ('Lother', lambda f: f['smell'] == 'QS3' and f['subtype'] in LOADER_OTHER),
    ('F', lambda f: f['smell'] == 'QS6' and not smell(f)),
    ('AnyNoFloat', lambda f: not (f['smell'] == 'QS6' and not smell(f))),
    ('AnyAll', lambda f: True),
])


def triple(fs):
    return dict(occ=len(fs), files=len({(f['repo_id'], f['path']) for f in fs}), repos=len({f['repo_id'] for f in fs}),
                uniq=len({(f['blob'], f['line'], f['smell'], f['subtype']) for f in fs}),
                nb=sum(1 for f in fs if f['kind'] == 'ipynb'))


prev = {}
for g, pred in GROUPS.items():
    fs = [f for f in findings if pred(f)]
    row = dict(all=triple(fs), nt=triple([f for f in fs if f['role'] != 'test']), test=triple([f for f in fs if f['role'] == 'test']))
    for name, lp in LISTS.items():
        sub = [f for f in fs if f['role'] != 'test' and lp(f['stratum'])]
        k = len({f['repo_id'] for f in sub})
        lo, hi = wilson(k, DEN[name])
        row['nt_' + name] = dict(triple(sub), pct=100 * k / DEN[name] if DEN[name] else 0.0, lo=100 * lo, hi=100 * hi, den=DEN[name])
        row['all_' + name] = triple([f for f in fs if lp(f['stratum'])])
    # without the packages of the Qiskit organisation
    sub = [f for f in fs if f['role'] != 'test' and f['repo_id'] not in ORG]
    row['nt_noorg'] = dict(triple(sub), den=len(nt_repos['All'] - ORG))
    prev[g] = row
R['prevalence'] = prev
R['subtypes_nt'] = {f'{grp(k[0])}:{k[1]}:{k[2]}:{k[3]}': v for k, v in
                    sorted(C((f['stratum'], f['smell'], f['subtype'], f['level']) for f in findings if f['role'] != 'test').items())}
R['rejected'] = len(findings_raw) - len(findings)
R['reported'] = dict(all=len(findings_raw), dev=sum(1 for f in findings_raw if f['stratum'] != 'N'),
                     N=sum(1 for f in findings_raw if f['stratum'] == 'N'))
R['org'] = dict(repos=len(ORG & {f['repo_id'] for f in qfiles}), repos_nt=len(ORG & nt_repos['All']),
                nt_smell_occ=sum(1 for f in findings if smell(f) and f['role'] != 'test' and f['repo_id'] in ORG),
                nt_smell_repos=len({f['repo_id'] for f in findings if smell(f) and f['role'] != 'test' and f['repo_id'] in ORG}),
                sdk_test=sum(1 for f in findings if f['role'] == 'test' and f['repo_id'] == SDK),
                sdk_nt=sum(1 for f in findings if f['role'] != 'test' and f['repo_id'] == SDK),
                sdk_nt_smell=sum(1 for f in findings if f['role'] != 'test' and f['repo_id'] == SDK and smell(f)))

conc = {}
for g, pred in GROUPS.items():
    c = C(f['repo_id'] for f in findings if pred(f) and f['role'] != 'test')
    if c:
        conc[g] = dict(top=c.most_common(1)[0][1], total=sum(c.values()), top3=sum(v for _, v in c.most_common(3)))
R['concentration'] = conc

# ---------------------------------------------------------------- conditional prevalence
has_out = set()
for f in nt:
    if f['kind'] != 'ipynb' or f['blob'] in has_out:
        continue
    try:
        nb = json.load(open(os.path.join(CORPUS, store[(f['repo_id'], f['path'])]), encoding='utf-8', errors='replace'))
    except (OSError, KeyError, ValueError):
        continue
    if any(c.get('out') for c in nb.get('cells', [])):
        has_out.add(f['blob'])
R['notebooks_with_output'] = dict(files=sum(1 for f in nt if f['blob'] in has_out), notebooks=sum(1 for f in nt if f['kind'] == 'ipynb'))
BASE = {
    'QS1': lambda f: bool(f.get('sites')),
    'QS2': lambda f: f['kind'] == 'ipynb' and f['blob'] in has_out,
    'QS4': lambda f: (f.get('apis') or {}).get('qasm_parse', 0) > 0,
    'QS5': lambda f: bool(f.get('sites')),
    'QS6': lambda f: (f.get('apis') or {}).get('install_pin_sdk', 0) > 0,
    'F': lambda f: f['n_install'] > 0,
}
cond = {}
for g in ('QS1', 'QS2', 'QS3', 'QS3qpy', 'QS3pickle', 'QS4', 'QS5', 'QS6', 'F'):
    cond[g] = {}
    for name, lp in LISTS.items():
        if g.startswith('QS3'):
            loader = GROUPS['L' + g[3:]] if g != 'QS3' else GROUPS['L']
            base = {f['repo_id'] for f in findings if loader(f) and f['role'] != 'test' and lp(f['stratum'])}
        else:
            base = {f['repo_id'] for f in nt if lp(f['stratum']) and BASE[g](f)}
        hit = {f['repo_id'] for f in findings if GROUPS[g](f) and f['role'] != 'test' and lp(f['stratum'])}
        lo, hi = wilson(len(hit & base), len(base))
        cond[g][name] = dict(base=len(base), hit=len(hit & base), outside=len(hit - base),
                             pct=100 * len(hit & base) / len(base) if base else 0.0, lo=100 * lo, hi=100 * hi)
R['conditional'] = cond

# ---------------------------------------------------------------- authentication call sites
def category(cat):
    if cat in ('saved', 'none'):
        return 'stored'
    if cat.startswith('external:'):
        return 'runtime_read'
    if cat in ('placeholder', 'hardcoded'):
        return cat
    return 'unresolved'


def site_table(fs):
    t = DD(C)
    for f in fs:
        for k, v in (f.get('sites') or {}).items():
            gen, tail, cat = k.split('|')
            t[gen][category(cat)] += v
    return {g: dict(c) for g, c in t.items()}


def chan_table(fs):
    t = DD(C)
    for f in fs:
        for k, v in (f.get('chan') or {}).items():
            ch, cat = k.split('|')
            ch = {'ibm_cloud': 'current', 'ibm_quantum_platform': 'current', 'ibm_quantum': 'classic', 'default': 'default'}.get(ch, 'other')
            t[ch][category(cat)] += v
    return {g: dict(c) for g, c in t.items()}


auth = {}
for name, lp in (('dev', lambda s: s != 'N'), ('N', lambda s: s == 'N'), ('all', lambda s: True)):
    sub = [f for f in nt if lp(f['stratum'])]
    auth[name] = dict(sites=site_table(sub), chan=chan_table(sub),
                      sites_nb=site_table([f for f in sub if f['kind'] == 'ipynb']),
                      sites_py=site_table([f for f in sub if f['kind'] == 'py']),
                      files=sum(1 for f in sub if f.get('sites')), repos=len({f['repo_id'] for f in sub if f.get('sites')}))
    tot = C()
    for c in auth[name]['sites'].values():
        tot.update(c)
    auth[name]['totals'] = dict(tot)
    cur = auth[name]['chan'].get('current', {})
    n_cur = sum(cur.values())
    passing = n_cur - cur.get('stored', 0)
    auth[name]['current'] = dict(sites=n_cur, passing=passing, hard=cur.get('hardcoded', 0),
                                 upper=100 * wilson(cur.get('hardcoded', 0), n_cur)[1],
                                 upper_passing=100 * wilson(cur.get('hardcoded', 0), passing)[1],
                                 repos=len({f['repo_id'] for f in sub if any(k.split('|')[0] in ('ibm_cloud', 'ibm_quantum_platform') for k in (f.get('chan') or {}))}))
R['auth'] = auth
R['auth_all_code'] = dict(sites=sum(sum(c.values()) for c in site_table(qfiles).values()), files=sum(1 for f in qfiles if f.get('sites')),
                          repos=len({f['repo_id'] for f in qfiles if f.get('sites')}))
# where the placeholder literals sit
ph = C()
for f in qfiles:
    for k, v in (f.get('sites') or {}).items():
        if k.endswith('|placeholder'):
            ph[(f['role'], f['kind'])] += v
R['placeholder_sites'] = {f'{a}:{b}': v for (a, b), v in sorted(ph.items())}
ph_nt = C()
for f in nt:
    for k, v in (f.get('sites') or {}).items():
        if k.endswith('|placeholder'):
            ph_nt[('nb' if f['kind'] == 'ipynb' else f['role'])] += v
R['placeholder_sites_nt'] = dict(ph_nt)
# programs that write an account with the retired interface, for the comparison with LintQ
writers = [f for f in qfiles if any(k.split('|')[1] in ('save_account', 'enable_account') for k in (f.get('sites') or {}))]
writers_hc = [f for f in writers if any(k.split('|')[1] in ('save_account', 'enable_account') and k.endswith('|hardcoded') for k in f['sites'])]
R['writers'] = {g: dict(files=sum(1 for f in writers if grp(f['stratum']) == g), hardcoded=sum(1 for f in writers_hc if grp(f['stratum']) == g))
                for g in ('dev', 'N')}

# ---------------------------------------------------------------- QS1 and QS2 in detail
dates = {}
p_dates = os.path.join(OUT, 'file_dates.jsonl')
if os.path.exists(p_dates):
    for l in open(p_dates):
        d = json.loads(l)
        dates[(d['repo_id'], d['path'])] = d
q1 = [f for f in findings if f['smell'] == 'QS1']
q2 = [f for f in findings if f['smell'] == 'QS2']


def cred_detail(fs, group):
    tags = DD(set)
    fmt = {}
    for f in fs:
        tags[f['tag']].add(f['repo_id'])
        fmt[f['tag']] = f['subtype']
    fkeys = sorted({(f['repo_id'], f['path']) for f in fs})
    ages, years, before = [], C(), 0
    repos_after = set()
    for k in fkeys:
        d = dates.get(k)
        if not d or not d.get('last_changed'):
            continue
        dt = datetime.date.fromisoformat(d['last_changed'][:10])
        ages.append((SNAP['N' if group == 'N' else 'dev'] - dt).days / 30.4375)
        years[dt.year] += 1
        before += dt < SUNSET
        if dt >= SUNSET:
            repos_after.add(k[0])
    return dict(
        occ=len(fs), files=len(fkeys), repos=len({f['repo_id'] for f in fs}), nt_occ=sum(1 for f in fs if f['role'] != 'test'),
        nt_repos=len({f['repo_id'] for f in fs if f['role'] != 'test'}),
        by_api=dict(C(f['api'].split(':')[0] if f['api'].startswith('assign:') else f['api'] for f in fs)),
        by_form=dict(C(f.get('form', '?') for f in fs)), by_kind=dict(C(f['kind'] for f in fs)),
        by_subtype=dict(C(f['subtype'] for f in fs)), by_role=dict(C(f['role'] for f in fs)), by_gen=dict(C(f.get('gen') or 'none' for f in fs)),
        tokens=len(tags), tokens_by_format=dict(C(fmt.values())), tokens_multi_repo=sum(1 for rs in tags.values() if len(rs) > 1),
        repos_by_format={k: len({f['repo_id'] for f in fs if f['subtype'] == k}) for k in set(fmt.values())},
        files_by_format={k: len({(f['repo_id'], f['path']) for f in fs if f['subtype'] == k}) for k in set(fmt.values())},
        dated_files=len(ages), median_age_months=statistics.median(ages) if ages else None,
        changed_before_sunset=before, last_changed_years=dict(sorted(years.items())), repos_with_files_after_sunset=len(repos_after),
        files_nb=sum(1 for k in fkeys if k[1].endswith('.ipynb')))


R['QS1'] = {g: cred_detail([f for f in q1 if (g == 'all' or grp(f['stratum']) == g)], g) for g in ('dev', 'N', 'all')}
R['QS2'] = {g: dict(occ=sum(1 for f in q2 if grp(f['stratum']) == g), files=len({(f['repo_id'], f['path']) for f in q2 if grp(f['stratum']) == g}),
                    repos=len({f['repo_id'] for f in q2 if grp(f['stratum']) == g}),
                    by_subtype=dict(C(f['subtype'] for f in q2 if grp(f['stratum']) == g))) for g in ('dev', 'N')}
# tokens seen on both sides (the hash key is the same within one detector run)
tag_groups = DD(set)
for f in q1:
    tag_groups[f['tag']].add(grp(f['stratum']))
R['QS1']['tokens_on_both'] = sum(1 for v in tag_groups.values() if len(v) == 2)
tag_repos = DD(set)
for f in q1:
    tag_repos[f['tag']].add(f['repo_id'])
shared = {t for t, rs in tag_repos.items() if len(rs) > 1}
R['QS1']['shared'] = dict(tokens=len(shared), repos=len({r for t in shared for r in tag_repos[t]}),
                          max_repos=max((len(tag_repos[t]) for t in shared), default=0),
                          occ=sum(1 for f in q1 if f['tag'] in shared))
# current-format keys: occurrences, keys, repositories, dates
cur = [f for f in q1 if f['subtype'] == 'ibm_cloud']
cur_dates = [dates[(f['repo_id'], f['path'])]['last_changed'][:10] for f in cur if (f['repo_id'], f['path']) in dates]
R['QS1']['current'] = dict(occ=len(cur), keys=len({f['tag'] for f in cur}), repos=len({f['repo_id'] for f in cur}),
                           files=len({(f['repo_id'], f['path']) for f in cur}), by_list=dict(C(grp(f['stratum']) for f in cur)),
                           top_repo=max(C(f['repo_id'] for f in cur).values()) if cur else 0,
                           changed_2026=sum(1 for d in cur_dates if d[:4] == '2026'), changed_after_sunset=sum(1 for d in cur_dates if d >= SUNSET.isoformat()),
                           by_kind=dict(C(f['kind'] for f in cur)))

# ---------------------------------------------------------------- recall of QS1: format sweeps over the raw text
HEX128 = re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{128}(?![0-9a-fA-F])')
K44 = re.compile(r'(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-]{44}(?![A-Za-z0-9_\-+/=])')
KEYWORD = re.compile(r'token|api[_ \-]?key|apikey|secret|passw|credential', re.I)
q1_by_file = DD(list)
for f in q1:
    q1_by_file[(f['repo_id'], f['path'])].append(f)
rej_lines = DD(set)
for f in findings_raw:
    if fkey(f) in REJECTED and f['smell'] == 'QS1':
        rej_lines[(f['repo_id'], f['path'])].update(range(f['line'], (f.get('end_line') or f['line']) + 1))


def raw_lines(f):
    try:
        raw = open(os.path.join(CORPUS, store[(f['repo_id'], f['path'])]), encoding='utf-8', errors='replace').read()
    except (OSError, KeyError):
        return []
    if f['kind'] == 'ipynb':
        lines = []
        try:
            cells = json.loads(raw).get('cells', [])
        except ValueError:
            return []
        for cell in cells:
            lines.extend((cell.get('src') or '').split('\n'))
            lines.append('')
        return lines
    return raw.split('\n')


sweep = {g: dict(hex=dict(lines=0, sink=0, lexical=0, rejected=0, miss=0), key=dict(lines=0, sink=0, lexical=0, miss_keyword=0, miss_keyword_nt=0,
                                                                                   miss_other=0, miss_other_nt=0)) for g in ('dev', 'N')}
sw_tokens = {g: set() for g in ('dev', 'N')}
for f in qfiles:
    lines = raw_lines(f)
    if not lines:
        continue
    g = grp(f['stratum'])
    cov_sink, cov_lex = set(), set()
    for x in q1_by_file.get((f['repo_id'], f['path']), []):
        tgt = cov_lex if x.get('form') == 'lexical' else cov_sink
        tgt.update(range(x['line'], (x.get('end_line') or x['line']) + 1))
        tgt.update(x.get('lit_lines') or [])
    rej = rej_lines.get((f['repo_id'], f['path']), set())
    for i, l in enumerate(lines, 1):
        if len(l) < 44:
            continue
        m = HEX128.search(l)
        if m and len(set(m.group(0).lower())) >= 8:
            s = sweep[g]['hex']
            s['lines'] += 1
            sw_tokens[g].add(detect.tag(m.group(0)))
            if i in cov_sink:
                s['sink'] += 1
            elif i in cov_lex:
                s['lexical'] += 1
            elif i in rej:
                s['rejected'] += 1
            else:
                s['miss'] += 1
            continue
        for m in K44.finditer(l):
            if detect.classify_secret(m.group(0)) != 'ibm_cloud':
                continue
            s = sweep[g]['key']
            s['lines'] += 1
            if i in cov_sink:
                s['sink'] += 1
            elif i in cov_lex:
                s['lexical'] += 1
            elif KEYWORD.search(l):
                s['miss_keyword'] += 1
                s['miss_keyword_nt'] += f['role'] != 'test'
            else:
                s['miss_other'] += 1
                s['miss_other_nt'] += f['role'] != 'test'
            break
for g in sweep:
    sweep[g]['hex']['tokens'] = len(sw_tokens[g])
R['sweep'] = sweep
del sw_tokens

# ---------------------------------------------------------------- committed account files
acct = dict(repos_scanned=0, files=0, repos=0, dotenv=0, qiskit_json=0, qiskitrc=0, non_template=0, with_key=0, with_key_repos=0,
            key_formats={}, with_key_repo_has_qs1=0, by_group={})
p_acct = os.path.join(OUT, 'account_files.jsonl')
if os.path.exists(p_acct):
    rows = [json.loads(l) for l in open(p_acct)]
    acct['repos_scanned'] = sum(1 for r in rows if r['status'] == 'ok')
    q1_repos = {f['repo_id'] for f in q1}
    fl = [(r, x) for r in rows for x in r['files']]
    acct['files'] = len(fl)
    acct['repos'] = len({r['repo_id'] for r, _ in fl})
    acct['dotenv'] = sum(1 for _, x in fl if x['kind'] == 'dotenv')
    acct['qiskit_json'] = sum(1 for _, x in fl if x['kind'] == 'qiskit-ibm.json')
    acct['qiskitrc'] = sum(1 for _, x in fl if x['kind'] == 'qiskitrc')
    acct['non_template'] = sum(1 for _, x in fl if not x['template'])
    keyed = [(r, x) for r, x in fl if x.get('ibm_legacy') or x.get('ibm_cloud')]
    acct['with_key'] = len(keyed)
    acct['with_key_repos'] = len({r['repo_id'] for r, _ in keyed})
    acct['key_formats'] = dict(ibm_legacy=sum(1 for _, x in keyed if x.get('ibm_legacy')), ibm_cloud=sum(1 for _, x in keyed if x.get('ibm_cloud')))
    acct['with_key_repo_has_qs1'] = len({r['repo_id'] for r, _ in keyed} & q1_repos)
    acct['by_group'] = dict(C(grp(r['stratum']) for r, _ in keyed))
    acct['placeholder_only'] = sum(1 for _, x in fl if not x['template'] and not (x.get('ibm_legacy') or x.get('ibm_cloud')))
R['account_files'] = acct

# ---------------------------------------------------------------- loaders, OpenQASM, installs
q3 = [f for f in findings if f['smell'] == 'QS3']
loaders = {}
for g, lp in (('dev', lambda s: s != 'N'), ('N', lambda s: s == 'N'), ('all', lambda s: True)):
    sub = [f for f in q3 if f['role'] != 'test' and lp(f['stratum'])]
    loaders[g] = dict(calls=len(sub), repos=len({f['repo_id'] for f in sub}), origin=dict(C(f.get('origin') or '?' for f in sub)),
                      by_loader={s: dict(calls=sum(1 for f in sub if f['subtype'] == s),
                                         repos=len({f['repo_id'] for f in sub if f['subtype'] == s}),
                                         smell=sum(1 for f in sub if f['subtype'] == s and smell(f)),
                                         smell_repos=len({f['repo_id'] for f in sub if f['subtype'] == s and smell(f)}),
                                         origin=dict(C(f.get('origin') or '?' for f in sub if f['subtype'] == s)))
                                 for s in ('qpy', 'pickle', 'numpy', 'torch', 'yaml')},
                      smell_by_role=dict(C(f['role'] for f in sub if smell(f))), smell_by_kind=dict(C(f['kind'] for f in sub if smell(f))),
                      smell_src_repos=len({f['repo_id'] for f in sub if smell(f) and f['role'] == 'src'}))
R['loaders'] = loaders
R['loaders_test'] = dict(calls=sum(1 for f in q3 if f['role'] == 'test'), origin=dict(C(f.get('origin') or '?' for f in q3 if f['role'] == 'test')))
apis, apis_nt = {g: C() for g in ('dev', 'N')}, {g: C() for g in ('dev', 'N')}
api_repos_nt = DD(set)
for f in qfiles:
    for k, v in (f.get('apis') or {}).items():
        apis[grp(f['stratum'])][k] += v
        if f['role'] != 'test':
            apis_nt[grp(f['stratum'])][k] += v
            api_repos_nt[k].add(f['repo_id'])
R['apis'] = {g: dict(apis[g]) for g in apis}
R['apis_nt'] = {g: dict(apis_nt[g]) for g in apis_nt}
q4 = [f for f in findings if f['smell'] == 'QS4']
R['QS4'] = dict(parse_calls=sum(apis[g].get('qasm_parse', 0) for g in apis), parse_calls_nt=sum(apis_nt[g].get('qasm_parse', 0) for g in apis),
                parse_repos_nt=len(api_repos_nt['qasm_parse']),
                by_arg={k[5:]: sum(apis[g].get(k, 0) for g in apis) for k in ('qasm_literal', 'qasm_param', 'qasm_roundtrip', 'qasm_file', 'qasm_other')},
                flagged={g: sum(1 for f in q4 if grp(f['stratum']) == g) for g in ('dev', 'N')},
                flagged_nt={g: sum(1 for f in q4 if grp(f['stratum']) == g and f['role'] != 'test') for g in ('dev', 'N')},
                nt_repos={g: len({f['repo_id'] for f in q4 if grp(f['stratum']) == g and f['role'] != 'test'}) for g in ('dev', 'N')},
                test_sdk=sum(1 for f in q4 if f['role'] == 'test' and f['repo_id'] == SDK),
                top_test_repo=max(C(f['repo_id'] for f in q4 if f['role'] == 'test').values()) if q4 else 0)
R['decoder'] = dict(calls=sum(apis[g].get('indirect:runtime_decoder', 0) for g in apis),
                    calls_nt=sum(apis_nt[g].get('indirect:runtime_decoder', 0) for g in apis),
                    repos_nt=len(api_repos_nt['indirect:runtime_decoder']))
q6 = [f for f in findings if f['smell'] == 'QS6']
pins = [f for f in q6 if f['subtype'] == 'advisory_pin']


def pin_class(f):
    return 'old' if 'CVE-2025-2000' in (f.get('code_execution') or []) else ('recent' if f.get('code_execution') else 'dos_only')


inst = {}
for g, lp in (('dev', lambda s: s != 'N'), ('N', lambda s: s == 'N'), ('all', lambda s: True)):
    qf = [f for f in qfiles if lp(f['stratum'])]
    pp = [f for f in pins if lp(f['stratum'])]
    after = 0
    for f in pp:
        first_ce = min((b['published'] for b in advisories.BULLETINS if b['cve'] in (f.get('code_execution') or [])), default=None)
        after += bool(first_ce) and man[f['repo_id']]['head_date'][:10] >= first_ce
    inst[g] = dict(cmds=sum(f['n_install'] for f in qf), files=sum(1 for f in qf if f['n_install']),
                   repos=len({f['repo_id'] for f in qf if f['n_install']}),
                   floating=sum(1 for f in q6 if lp(f['stratum']) and f['level'] == 'indicator'),
                   floating_repos=len({f['repo_id'] for f in q6 if lp(f['stratum']) and f['level'] == 'indicator'}),
                   sdk_pins=sum((f.get('apis') or {}).get('install_pin_sdk', 0) for f in qf),
                   sdk_pins_clear=sum((f.get('apis') or {}).get('install_pin_sdk_clear', 0) for f in qf),
                   pins=len(pp), pin_repos=len({f['repo_id'] for f in pp}), pin_class=dict(C(pin_class(f) for f in pp)),
                   pin_class_repos={k: len({f['repo_id'] for f in pp if pin_class(f) == k}) for k in ('old', 'recent', 'dos_only')},
                   pin_versions=dict(C(f.get('version') for f in pp)), pin_uniq=len({(f['blob'], f['line']) for f in pp}),
                   head_after_advisory=after,
                   pin_same_file_qpy=len({(f['repo_id'], f['path']) for f in pp} & {(f['repo_id'], f['path']) for f in q3 if f['subtype'] == 'qpy'}))
R['installs'] = inst

# ---------------------------------------------------------------- declared dependencies (manifests)
rel = json.load(open(os.path.join(DATA, 'qiskit_releases.json')))
terra = json.load(open(os.path.join(DATA, 'terra_releases.json')))


def stable(vs):
    out = []
    for v in vs:
        try:
            x = Version(v)
        except InvalidVersion:
            continue
        if not x.is_prerelease and not x.is_devrelease:
            out.append(x)
    return sorted(out)


RELS = {'qiskit': stable(rel), 'qiskit-terra': stable(terra)}
R['newest_release'] = str(RELS['qiskit'][-1])


def adv_class(name, v):
    """Class of a release with respect to the code-execution bulletins for the QPY loader."""
    ce = advisories.code_execution(name, str(v))
    if not ce:
        return 'clear'
    return 'old' if 'CVE-2025-2000' in ce else 'recent'


def poetry_spec(s):
    s = s.strip()
    if s in ('*', ''):
        return ''
    parts = []
    for p in s.split(','):
        p = p.strip()
        m = re.fullmatch(r'\^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?.*', p)
        if m:
            a, b, c = m.group(1), m.group(2), m.group(3)
            lo = '.'.join(x for x in (a, b, c) if x is not None)
            if int(a) > 0 or b is None:
                hi = f'{int(a) + 1}'
            elif int(b) > 0 or c is None:
                hi = f'0.{int(b) + 1}'
            else:
                hi = f'0.0.{int(c) + 1}'
            parts.append(f'>={lo},<{hi}')
            continue
        m = re.fullmatch(r'~\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?.*', p)
        if m and not p.startswith('~='):
            a, b, c = m.group(1), m.group(2), m.group(3)
            lo = '.'.join(x for x in (a, b, c) if x is not None)
            hi = f'{int(a) + 1}' if b is None else f'{a}.{int(b) + 1}'
            parts.append(f'>={lo},<{hi}')
            continue
        if re.fullmatch(r'\d+(\.\d+)*(\.\*)?', p):
            parts.append('==' + p)
            continue
        parts.append(p)
    return ','.join(parts)


def norm_name(n):
    return re.sub(r'[-_.]+', '-', n).lower()


def from_pep508(s):
    s = s.split(' #')[0].strip()
    try:
        r = Requirement(s)
    except InvalidRequirement:
        m = re.match(r'^(qiskit[A-Za-z0-9_\-]*)\s*(\[[^\]]*\])?\s*$', s)
        if m:
            return (norm_name(m.group(1)), '')
        return None
    if r.url:
        return (norm_name(r.name), 'URL')
    return (norm_name(r.name), str(r.specifier))


def manifest_reqs(path, text):
    """(package, specifier string) pairs declared in one manifest."""
    base = os.path.basename(path).lower()
    out = []
    if base.endswith('.txt'):
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith(('#', '-')):
                continue
            r = from_pep508(line)
            if r:
                out.append(r)
    elif base.endswith('.toml') or base == 'pipfile':
        try:
            d = tomllib.loads(text)
        except Exception:
            return out
        proj = d.get('project') or {}
        for s in proj.get('dependencies') or []:
            if isinstance(s, str):
                r = from_pep508(s)
                if r:
                    out.append(r)
        for sect in (((d.get('tool') or {}).get('poetry') or {}).get('dependencies') or {}, d.get('packages') or {}):
            if isinstance(sect, dict):
                for name, spec in sect.items():
                    if isinstance(spec, dict):
                        if 'git' in spec or 'path' in spec or 'url' in spec:
                            out.append((norm_name(name), 'URL'))
                            continue
                        spec = spec.get('version', '*')
                    if isinstance(spec, str):
                        out.append((norm_name(name), poetry_spec(spec)))
    elif base == 'setup.cfg':
        cp = configparser.ConfigParser()
        try:
            cp.read_string(text)
            raw = cp.get('options', 'install_requires', fallback='')
        except Exception:
            raw = ''
        for line in raw.splitlines():
            r = from_pep508(line) if line.strip() else None
            if r:
                out.append(r)
    elif base.endswith(('.yml', '.yaml')):
        try:
            d = yaml.safe_load(text)
        except Exception:
            return out
        deps = d.get('dependencies') if isinstance(d, dict) else None
        for dep in deps or []:
            if isinstance(dep, str):
                m = re.match(r'^(?:[\w\-]+::)?([A-Za-z0-9_.\-]+)\s*(.*)$', dep.strip())
                if m:
                    spec = m.group(2).strip().split(' ')[0]
                    if re.fullmatch(r'=\d[\w.]*', spec):
                        spec = '==' + spec[1:] + ('.*' if spec.count('.') < 2 else '')
                    out.append((norm_name(m.group(1)), spec))
            elif isinstance(dep, dict):
                for s in dep.get('pip') or []:
                    if isinstance(s, str) and not s.startswith('-'):
                        r = from_pep508(s)
                        if r:
                            out.append(r)
    elif base == 'setup.py':
        try:
            tree = ast.parse(text)
        except Exception:
            return out
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.match(r'^qiskit[A-Za-z0-9_\-]*\s*(\[[^\]]*\])?\s*([<>=!~]=?[^;]*)?$', n.value.strip()):
                r = from_pep508(n.value.strip())
                if r:
                    out.append(r)
    return out


def classify_spec(name, spec):
    """(shape, class of the newest release the constraint admits or None)."""
    if spec == 'URL':
        return 'url', None
    try:
        ss = SpecifierSet(spec)
    except InvalidSpecifier:
        return 'unparsed', None
    ops = {s.operator for s in ss}
    if not ops:
        shape = 'floating'
    elif ops <= {'=='} and not any(s.version.endswith('.*') for s in ss) or ops <= {'==='}:
        shape = 'exact'
    elif ops & {'<', '<=', '~=', '=='}:
        shape = 'capped'
    else:
        shape = 'lower_bound'
    ok = [v for v in RELS[name] if ss.contains(v, prereleases=False)]
    if not ok:
        return shape, None
    return shape, adv_class(name, max(ok))


decl = DD(list)      # repo -> [(package, shape, class)]
n_manifests = 0
for r in corpus_idx:
    base = os.path.basename(r['path']).lower()
    if not (r['kind'] == 'manifest' or base == 'setup.py'):
        continue
    if man[r['repo_id']]['stratum'] == 'T':
        continue
    try:
        text = open(os.path.join(CORPUS, r['store']), encoding='utf-8', errors='replace').read()
    except OSError:
        continue
    n_manifests += 1
    for name, spec in manifest_reqs(r['path'], text):
        if name in ('qiskit', 'qiskit-terra'):
            shape, cls = classify_spec(name, spec)
            decl[r['repo_id']].append((name, shape, cls))
RANK = {'old': 2, 'recent': 1, 'clear': 0}
repo_decl = {}
for repo, lst in decl.items():
    cl = [c for (_, _, c) in lst if c is not None]
    if not cl:
        continue
    # a repository is held back if every Qiskit constraint in its manifests excludes the fixed releases
    best = min(cl, key=RANK.get)
    repo_decl[repo] = dict(best=best, worst=max(cl, key=RANK.get), terra=any(n == 'qiskit-terra' for (n, _, _) in lst),
                           shapes=sorted({s for (_, s, c) in lst if c is not None}))
deps = {}
for g, lp in (('dev', lambda s: s != 'N'), ('N', lambda s: s == 'N'), ('all', lambda s: True)):
    qrepos = {f['repo_id'] for f in nt if lp(f['stratum']) and f['stratum'] != 'T'}
    dr = {r: d for r, d in repo_decl.items() if r in qrepos}
    qpy_any = {f['repo_id'] for f in q3 if f['subtype'] == 'qpy' and f['role'] != 'test' and lp(f['stratum']) and f['stratum'] != 'T'}
    qpy_smell = {f['repo_id'] for f in q3 if f['subtype'] == 'qpy' and f['role'] != 'test' and smell(f) and lp(f['stratum']) and f['stratum'] != 'T'}
    deps[g] = dict(repos_q=len(qrepos), declaring=len(dr), best=dict(C(d['best'] for d in dr.values())),
                   held_back=sum(1 for d in dr.values() if d['best'] != 'clear'),
                   held_back_old=sum(1 for d in dr.values() if d['best'] == 'old'),
                   held_back_recent=sum(1 for d in dr.values() if d['best'] == 'recent'),
                   any_old=sum(1 for d in dr.values() if d['worst'] == 'old'),
                   qpy_repos=len(qpy_any), qpy_declaring=len(qpy_any & set(dr)),
                   qpy_held_back=sum(1 for r in qpy_any if r in dr and dr[r]['best'] != 'clear'),
                   qpy_held_back_old=sum(1 for r in qpy_any if r in dr and dr[r]['best'] == 'old'),
                   qpy_smell_repos=len(qpy_smell), qpy_smell_declaring=len(qpy_smell & set(dr)),
                   qpy_smell_held_back=sum(1 for r in qpy_smell if r in dr and dr[r]['best'] != 'clear'),
                   qpy_smell_held_back_old=sum(1 for r in qpy_smell if r in dr and dr[r]['best'] == 'old'))
deps['manifests_parsed'] = n_manifests
deps['spec_shapes'] = dict(C(s for lst in decl.values() for (_, s, _) in lst))
R['deps'] = deps

# ---------------------------------------------------------------- teaching material on list P
cats = {r['repo_id']: r['category'] for r in csv.DictReader(open(os.path.join(DATA, 'list_P_categories.csv'), encoding='utf-8'))}
edu = {r for r, c in cats.items() if c == 'Education/Tutorials'}
p_repos = nt_repos['P']
edu_q, rest_q = p_repos & edu, p_repos - edu


def share(pred, repos):
    hit = {f['repo_id'] for f in findings if pred(f) and f['role'] != 'test' and f['repo_id'] in repos}
    return dict(k=len(hit), n=len(repos), pct=100 * len(hit) / len(repos) if repos else 0.0)


R['teaching'] = dict(listed=len(edu), with_programs=len(edu_q),
                     edu={g: share(GROUPS[g], edu_q) for g in ('QS1', 'QS3', 'QS6', 'Any', 'F', 'AnyAll')},
                     rest={g: share(GROUPS[g], rest_q) for g in ('QS1', 'QS3', 'QS6', 'Any', 'F', 'AnyAll')})
parents = {m['parent'] for m in man.values() if m['stratum'] == 'T' and m.get('parent')}
low = {r.lower(): r for r in man}
par_q = {low[p.lower()] for p in parents if p.lower() in low} & nt_repos['All']
R['teaching']['parents'] = dict(listed=len(parents), with_programs=len(par_q),
                                **{g: share(GROUPS[g], par_q) for g in ('QS1', 'QS3', 'QS6', 'Any', 'F', 'AnyAll')})
# the copied tutorial notebooks: the largest group of repositories connected by shared tokens, and the old pin it carries
comp = {r: r for t in shared for r in tag_repos[t]}


def find(r):
    while comp[r] != r:
        r = comp[r]
    return r


for t in shared:
    rs = sorted(tag_repos[t])
    for r in rs[1:]:
        comp[find(r)] = find(rs[0])
groups_ = DD(set)
for r in comp:
    groups_[find(r)].add(r)
family = max(groups_.values(), key=len) if groups_ else set()
fam_tokens = {t for t in shared if tag_repos[t] <= family}
R['copies'] = dict(family_repos=len(family), copies=max(0, len(family) - 1), family_tokens=len(fam_tokens),
                   shared_tokens=len(shared), other_groups=len(groups_) - 1 if groups_ else 0,
                   old_pins=sum(1 for f in pins if pin_class(f) == 'old'),
                   old_pins_in_family=sum(1 for f in pins if pin_class(f) == 'old' and f['repo_id'] in family),
                   lists=dict(C(grp(man[r]['stratum']) for r in family)))

# ---------------------------------------------------------------- baselines (distinct occurrences)
base_dir = os.path.join(OUT, 'base')
bandit = DD(list)
bandit_rules, bandit_files = C(), DD(set)
pb = os.path.join(base_dir, 'bandit.json')
if os.path.exists(pb) and os.path.getsize(pb):
    bj = json.load(open(pb))
    for r in bj['results']:
        blob = os.path.basename(r['filename'])[:-3]
        bandit[blob].append((r['test_id'], r['line_number'], r.get('line_range') or [r['line_number']]))
        bandit_rules[r['test_id']] += 1
        bandit_files[r['test_id']].add(blob)
    R['bandit'] = dict(files=len(bj['metrics']) - 1, errors=len(bj.get('errors', [])), results=len(bj['results']),
                       rules={k: dict(hits=v, files=len(bandit_files[k])) for k, v in bandit_rules.most_common()})
ds = DD(list)
pd_ = os.path.join(base_dir, 'ds.json')
if os.path.exists(pd_) and os.path.getsize(pd_):
    dj = json.load(open(pd_))
    for fn, rs in dj['results'].items():
        for r in rs:
            ds[os.path.basename(fn)].append((r['type'], r['line_number']))
    R['detect_secrets'] = dict(files=len(dj['results']), hits=sum(len(v) for v in ds.values()),
                               types=dict(C(t for v in ds.values() for (t, _) in v)), version=dj.get('version'))
BANDIT_RULE = {'QS1': {'B105', 'B106', 'B107'}, 'QS3:pickle': {'B301'}, 'QS3:torch': {'B614'}, 'QS3:yaml': {'B506'}, 'QS5': {'B501'}}


def lines_of(f):
    ls = set(range(f['line'], (f.get('end_line') or f['line']) + 1))
    ls.update(f.get('lit_lines') or [])
    return ls


uniq = {}
uniq_nt = set()
for f in findings:
    k = (f['blob'], f['line'], f['smell'], f['subtype'])
    uniq.setdefault(k, f)
    if f['role'] != 'test':
        uniq_nt.add(k)
bl = {}
matched_ds = set()
form = DD(lambda: [0, 0, 0])
fmt_row = DD(lambda: [0, 0, 0, 0])
for key, f in uniq.items():
    g = f['smell'] if f['smell'] != 'QS3' else 'QS3:' + f['subtype']
    if f['smell'] == 'QS6':
        g = 'QS6:pin' if smell(f) else 'QS6:float'
    row = bl.setdefault(g, dict(n=0, bandit=0, ds=0, ds_ibm=0, nt=0, nt_bandit=0, nt_ds=0, smell=0))
    row['n'] += 1
    row['nt'] += key in uniq_nt
    row['smell'] += smell(f)
    ls = lines_of(f)
    rules = BANDIT_RULE.get(g, set())
    hb = any(b[0] in rules and (b[1] in ls or set(b[2]) & ls) for b in bandit.get(f['blob'], []))
    row['bandit'] += hb
    row['nt_bandit'] += hb and key in uniq_nt
    if f['smell'] == 'QS2':
        dhit = list(ds.get(f['blob'] + '.out.txt', []))
    else:
        dhit = [d for d in ds.get(f['blob'] + '.py', []) if d[1] in ls]
    row['ds'] += bool(dhit)
    row['ds_ibm'] += any(d[0] == 'IBM Cloud IAM Key' for d in dhit)
    row['nt_ds'] += bool(dhit) and key in uniq_nt
    for d in dhit:
        matched_ds.add((f['blob'] + ('.out.txt' if f['smell'] == 'QS2' else '.py'), d[1]))
    if f['smell'] == 'QS1':
        fo = f.get('form', '?')
        form[fo][0] += 1
        form[fo][1] += hb
        form[fo][2] += bool(dhit)
        fr = fmt_row[f['subtype']]
        fr[0] += 1
        fr[1] += hb
        fr[2] += bool(dhit)
        fr[3] += any(d[0] == 'IBM Cloud IAM Key' for d in dhit)
R['baseline'] = bl
R['baseline_qs1_form'] = {k: dict(n=v[0], bandit=v[1], ds=v[2]) for k, v in form.items()}
R['baseline_qs1_format'] = {k: dict(n=v[0], bandit=v[1], ds=v[2], ds_ibm=v[3]) for k, v in fmt_row.items()}
roles_of_blob = DD(set)
info_of_blob = {}
for f in qfiles:
    roles_of_blob[f['blob']].add(f['role'])
    info_of_blob.setdefault(f['blob'], f)
cred_hits = [(b, x[1]) for b, v in bandit.items() for x in v if x[0] in ('B105', 'B106', 'B107')]
R['baseline_noise'] = dict(bandit_cred_hits=len(cred_hits),
                           bandit_cred_in_tests=sum(1 for b, _ in cred_hits if roles_of_blob.get(b) == {'test'}))
# detect-secrets hits that do not fall on a QS1 or QS2 finding, grouped by what the line looks like
other = C()
other_nt_keyword = 0
rej_blob_lines = set()
for f in findings_raw:
    if fkey(f) in REJECTED:
        rej_blob_lines.update((f['blob'], k) for k in lines_of(f))
for name, hits in ds.items():
    if name.endswith('.out.txt'):
        for h in hits:
            if (name, h[1]) not in matched_ds:
                other['stored output'] += 1
        continue
    blob = name[:-3]
    try:
        L = open(os.path.join(OUT, 'synth', name), encoding='utf-8', errors='replace').read().split('\n')
    except OSError:
        L = []
    test = roles_of_blob.get(blob) == {'test'}
    for typ, ln in hits:
        if (name, ln) in matched_ds:
            continue
        line = L[ln - 1] if 0 < ln <= len(L) else ''
        vals = [m.group(1) for m in re.finditer(r'''['"]([^'"\n]{8,})['"]''', line)]
        classes = {detect.classify_secret(v) for v in vals}
        if (blob, ln) in rej_blob_lines:
            c = 'rejected finding'
        elif classes & {'ibm_legacy', 'ibm_cloud'}:
            c = 'provider format'
        elif KEYWORD.search(line) and 'other_secret' in classes:
            c = 'keyword and high-entropy value'
            other_nt_keyword += not test
        elif KEYWORD.search(line):
            c = 'keyword and placeholder'
        elif re.search(r'sha|hash|digest|revision|commit|checksum|upstream', line, re.I) or any(re.fullmatch(r'[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', v) for v in vals):
            c = 'digest or identifier'
        elif any(len(v) >= 80 for v in vals):
            c = 'encoded data'
        else:
            c = 'other'
        other[c] += 1
R['ds_other'] = dict(total=sum(other.values()), groups=dict(other), keyword_high_entropy_nt=other_nt_keyword)

# ---------------------------------------------------------------- inspection
val = {}
if label_rows:
    def tally(rows):
        d = dict(n=0, tp=0, fp=0, unsure=0)
        for r in rows:
            lab = final_label(r)
            if lab not in ('TP', 'FP', '?'):
                continue
            d['n'] += 1
            d['tp'] += lab == 'TP'
            d['fp'] += lab == 'FP'
            d['unsure'] += lab == '?'
        return d

    for g in ('dev', 'heldout'):
        rows = [r for r in label_rows if r['group'] == g]
        v = {}
        for s in ('QS1', 'QS2', 'QS4', 'QS5'):
            v[s] = tally([r for r in rows if r['smell'] == s])
        v['QS3'] = tally([r for r in rows if r['smell'] == 'QS3' and r['level'] == 'smell'])
        v['L'] = tally([r for r in rows if r['smell'] == 'QS3' and r['level'] == 'indicator'])
        v['L']['uncontrolled'] = sum(1 for r in rows if r['smell'] == 'QS3' and r['level'] == 'indicator' and final_origin(r) in ('caller', 'remote'))
        v['QS6'] = tally([r for r in rows if r['smell'] == 'QS6' and r['level'] == 'smell'])
        v['F'] = tally([r for r in rows if r['smell'] == 'QS6' and r['level'] == 'indicator'])
        v['Smells'] = tally([r for r in rows if r['level'] == 'smell'])
        v['Total'] = tally(rows)
        o = [r for r in rows if r['smell'] == 'QS3']
        v['origin_n'] = len(o)
        v['origin_agree'] = sum(1 for r in o if (final_origin(r) in ('caller', 'remote')) == (r['level'] == 'smell') and final_origin(r) != 'unresolved')
        v['origin_unsure'] = sum(1 for r in o if final_origin(r) == 'unresolved')
        val[g] = v
    authored = [r for r in label_rows if (r.get('author_label') or '').strip()]
    val['author'] = dict(n=len(authored), total=len(label_rows),
                         overturned=sum(1 for r in authored if r['author_label'].strip().upper() != r['label'].strip().upper()),
                         origin_overturned=sum(1 for r in label_rows if (r.get('author_origin') or '').strip()
                                               and r['author_origin'].strip().lower() != (r.get('origin') or '').strip().lower()))
    # second rater: Cohen's kappa over three outcomes
    p2 = os.path.join(VAL, 'second_rater.csv')
    val['second'] = dict(n=0)
    if os.path.exists(p2):
        MAP = {'tp': 'TP', 'correct': 'TP', 'fp': 'FP', 'incorrect': 'FP', '?': '?', 'cannot tell': '?', 'unsure': '?'}
        first = {r['vid']: final_label(r) for r in label_rows}
        loader_smell = {r['vid'] for r in label_rows if r['smell'] == 'QS3' and r['level'] == 'smell'}

        def second_outcome(r):
            lab = MAP.get((r.get('label') or '').strip().lower())
            if lab is None or r['vid'] not in loader_smell or lab != 'TP':
                return lab
            # the rater does not know the level of a loader call: a smell-level finding is correct only if the
            # rater's own origin says that the data is not under the control of the program
            org = (r.get('origin') or '').strip().lower()
            return 'TP' if org in ('caller', 'remote') else ('FP' if org in ('literal', 'memory') else '?')

        pairs = [(first[r['vid']], second_outcome(r)) for r in csv.DictReader(open(p2, encoding='utf-8'))
                 if r['vid'] in first and second_outcome(r)]
        if pairs:
            n = len(pairs)
            po = sum(a == b for a, b in pairs) / n
            ca, cb = C(a for a, _ in pairs), C(b for _, b in pairs)
            pe = sum(ca[k] * cb[k] for k in ('TP', 'FP', '?')) / (n * n)
            val['second'] = dict(n=n, agree=sum(a == b for a, b in pairs), kappa=(po - pe) / (1 - pe) if pe < 1 else 1.0)
R['validation'] = val

R['lintq'] = dict(warnings=153, programs=151, corpus=7568, writers=453, writers_flagged=145)
R['bulletins'] = dict(n=len(advisories.BULLETINS), qpy=sum(1 for b in advisories.BULLETINS if b['component'] == 'qpy'),
                      qpy_ce=sum(1 for b in advisories.BULLETINS if b['component'] == 'qpy' and b['effect'] == 'code_execution'),
                      list_date=advisories.LIST_DATE)

json.dump(R, open(os.path.join(OUT, 'analysis.json'), 'w'), indent=1, sort_keys=True, default=str)
print('analysis.json written;', len(findings_raw), 'findings reported,', len(findings), 'after removal of', len(REJECTED), 'rejected')
if '--no-tex' in sys.argv:
    sys.exit(0)
exec(open(os.path.join(HERE, 'analyse_tex.py')).read())
