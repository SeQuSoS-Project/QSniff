#!/usr/bin/env python3
"""Recompute the headline numbers with separate, deliberately simple code and compare them with results.tex.

Usage: check_independent.py OUT_DIR PAPER_DIR LABELS_CSV
The code below shares nothing with analyse.py; it only reads the detector output and the label file.
"""
import collections, csv, json, os, re, sys
out, paper, labels = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advisories  # noqa: E402

M = dict(re.findall(r'\\newcommand\{\\(\w+)\}\{(.*)\}', open(os.path.join(paper, 'results.tex')).read()))
val = lambda k: float(M[k].replace('{,}', ''))
files = [json.loads(l) for l in open(os.path.join(out, 'files.jsonl'))]
F0 = [json.loads(l) for l in open(os.path.join(out, 'findings.jsonl'))]
L = list(csv.DictReader(open(labels, encoding='utf-8')))


def lab(r):
    return (r.get('author_label') or '').strip().upper() or r['label'].strip().upper()


rejected = {(r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype']) for r in L if lab(r) == 'FP'}
F = [f for f in F0 if (f['repo_id'], f['path'], f['line'], f['smell'], f['subtype']) not in rejected]
q = [f for f in files if f['is_qiskit']]
nt = [f for f in q if f['role'] != 'test']
checks = []


def chk(name, got, macro):
    ok = abs(got - val(macro)) < 0.051
    checks.append(ok)
    print(('ok  ' if ok else 'DIFF'), f'{name}: recomputed {got:g}, paper {M[macro]} (\\{macro})')


isN = lambda f: f['stratum'] == 'N'
chk('Qiskit programs', len(q), 'QFilesAll')
chk('Qiskit programs, development lists', sum(not isN(f) for f in q), 'QFilesDev')
chk('repositories with Qiskit programs', len({f['repo_id'] for f in q}), 'RepoQAll')
chk('repositories with Qiskit programs, list N', len({f['repo_id'] for f in q if isN(f)}), 'RepoQN')
den = len({f['repo_id'] for f in nt})
denN = len({f['repo_id'] for f in nt if isN(f)})
chk('repositories with non-test Qiskit programs', den, 'RepoQNTAll')
chk('findings reported', len(F0), 'FindingsAll')
chk('findings rejected', len(F0) - len(F), 'FindingsRejected')
S = [f for f in F if f.get('level', 'smell') == 'smell']
G = [f for f in S if f['role'] != 'test']
chk('smell-level findings', len(S), 'SanyOcc')
chk('repos with a non-test smell', len({f['repo_id'] for f in G}), 'SanyReposNT')
chk('share of repos with a non-test smell', round(100 * len({f['repo_id'] for f in G}) / den, 1), 'SanyPctAll')
chk('share on list N', round(100 * len({f['repo_id'] for f in G if isN(f)}) / denN, 1), 'SanyPctN')
r3 = {f['repo_id'] for f in G if f['smell'] == 'QS3'}
chk('QS3 non-test repos', len(r3), 'SthreeReposNT')
chk('QS3 share', round(100 * len(r3) / den, 1), 'SthreePctAll')
chk('QS3 with qpy.load, repos', len({f['repo_id'] for f in G if f['smell'] == 'QS3' and f['subtype'] == 'qpy'}), 'SthreeQpyReposNT')
chk('QS3 with pickle, repos', len({f['repo_id'] for f in G if f['smell'] == 'QS3' and f['subtype'] == 'pickle'}), 'SthreePklReposNT')
for sm, mac in (('QS1', 'SoneReposNT'), ('QS2', 'StwoReposNT'), ('QS4', 'SfourReposNT'), ('QS5', 'SfiveReposNT'), ('QS6', 'SsixReposNT')):
    chk(sm + ' non-test repos', len({f['repo_id'] for f in G if f['smell'] == sm}), mac)
anyq = {f['repo_id'] for f in G if f['smell'] != 'QS3' or f['subtype'] == 'qpy'}
chk('quantum-specific variants, repos', len(anyq), 'SanyQReposNT')
Lc = [f for f in F if f['smell'] == 'QS3' and f['role'] != 'test']
chk('loader calls outside tests', len(Lc), 'LoadAll')
chk('repos with a loader call', len({f['repo_id'] for f in Lc}), 'LallReposNT')
chk('loader calls with caller-supplied data', sum(f.get('origin') in ('caller', 'remote') for f in Lc), 'LoadAllCaller')
allnt = [f for f in F if f['role'] != 'test']
chk('smell or any indicator, repos', len({f['repo_id'] for f in allnt}), 'SanyAllReposNT')
chk('smell or loader call, repos', len({f['repo_id'] for f in allnt if not (f['smell'] == 'QS6' and f.get('level') == 'indicator')}), 'SanyNoFloatReposNT')
c1 = [f for f in F if f['smell'] == 'QS1']
chk('QS1 occurrences', len(c1), 'CredAllOcc')
chk('QS1 files', len({(f['repo_id'], f['path']) for f in c1}), 'CredAllFiles')
chk('QS1 repos', len({f['repo_id'] for f in c1}), 'CredAllRepos')
chk('distinct credentials', len({f['tag'] for f in c1}), 'CredAllTokens')
chk('distinct tokens on the development lists', len({f['tag'] for f in c1 if not isN(f)}), 'CredDevTokens')
cur = [f for f in c1 if f['subtype'] == 'ibm_cloud']
chk('current-format keys', len({f['tag'] for f in cur}), 'KeyKeys')
chk('repos with a current-format key', len({f['repo_id'] for f in cur}), 'KeyRepos')
chk('current-format keys on the development lists', sum(not isN(f) for f in cur), 'CredDevCloud')
sites = collections.Counter()
chan = collections.Counter()
for f in nt:
    g = 'N' if isN(f) else 'dev'
    for k, v in (f.get('sites') or {}).items():
        gen, tail, cat = k.split('|')
        sites[(g, gen, cat)] += v
    for k, v in (f.get('chan') or {}).items():
        ch, cat = k.split('|')
        if ch in ('ibm_cloud', 'ibm_quantum_platform'):
            chan[(g, cat)] += v
passing = lambda g, gen: sum(v for (a, b, c), v in sites.items() if a == g and b == gen and c not in ('saved', 'none'))
chk('IBMQ token-passing sites, dev', passing('dev', 'ibmq'), 'SiteIbmqPassingDev')
chk('IBMQ literal sites, dev', sites[('dev', 'ibmq', 'hardcoded')], 'SiteIbmqHardDev')
chk('runtime token-passing sites, dev', passing('dev', 'runtime'), 'SiteRunPassingDev')
chk('runtime literal sites, dev', sites[('dev', 'runtime', 'hardcoded')], 'SiteRunHardDev')
chk('runtime literal sites, N', sites[('N', 'runtime', 'hardcoded')], 'SiteRunHardN')
chk('non-test call sites', sum(sites.values()), 'AuthAll')
chk('current-channel sites, dev', sum(v for (g, c), v in chan.items() if g == 'dev'), 'CurDevSites')
chk('current-channel literals, dev', chan[('dev', 'hardcoded')], 'CurDevHard')
chk('current-channel sites, N', sum(v for (g, c), v in chan.items() if g == 'N'), 'CurNSites')
chk('current-channel literals, N', chan[('N', 'hardcoded')], 'CurNHard')
pins = [f for f in F if f['smell'] == 'QS6' and f['subtype'] == 'advisory_pin']
chk('pins under advisory', len(pins), 'InstAllPins')
chk('pins under the 2025 advisory', sum('CVE-2025-2000' in (f.get('code_execution') or []) for f in pins), 'InstAllPinOld')
# every pin must really fall under a bulletin when checked against the table directly
bad = [f for f in pins if not advisories.applicable('qiskit' if 'qiskit-terra' not in (f.get('pkgs') or []) else 'qiskit-terra', f['version'])]
chk('pins that fall under no bulletin', len(bad), 'SfiveReposNT')      # must be 0; the macro is 0 as well
chk('bulletins in the table', len(advisories.BULLETINS), 'BulletinsAll')
held = [r for r in L if r['group'] == 'heldout']
chk('inspected findings', len(L), 'VAllN')
chk('held-out smell findings inspected', sum(r['level'] == 'smell' for r in held), 'VHeldSmellN')
chk('held-out smell findings confirmed', sum(r['level'] == 'smell' and lab(r) == 'TP' for r in held), 'VHeldSmellTP')
print('all consistent' if all(checks) else 'INCONSISTENT')
